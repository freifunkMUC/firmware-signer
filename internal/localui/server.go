// Package localui is the web interface on the signer's own machine. It can use the private
// key, so every request has to prove that it comes from the person who started the program.
package localui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
	"github.com/freifunkMUC/firmware-signer/internal/changes"
	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/dest"
	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
	"github.com/freifunkMUC/firmware-signer/internal/keysource"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

const (
	defaultIdle     = 15 * time.Minute
	shutdownTimeout = 90 * time.Second // lets a running delivery finish
)

// Options configures New.
type Options struct {
	Config       *config.Config
	Policies     map[string]manifest.Policy
	Destinations []dest.Destination
	Logger       *slog.Logger
	Version      string
	Hint         string // shown on the overview
	// Open shows the link in the user's browser and returns what cleans up at the end; nil: only print it.
	Open func(link string) (func(), error)
	// SelfCheck compares the running binary with its release; nil means a development build.
	SelfCheck func(context.Context) webui.BuildInfo
}

// Server serves one user for one run of the program.
type Server struct {
	policies map[string]manifest.Policy
	dests    []dest.Destination
	ignore   []string
	named    []string // manifests in the configuration
	hint     string
	log      *slog.Logger
	keys     *keysource.Source
	port     int

	out    io.Writer
	idle   time.Duration
	now    func() time.Time
	render func(io.Writer, string, webui.Page) error

	source  changes.Source
	changes func(ctx context.Context, src changes.Source, from, to string) (changes.Info, error)
	confs   map[string]map[string]manifest.Policy // by version, guarded by revMu
	site    func(ctx context.Context, src changes.Source, version string) (map[string][]byte, error)

	open func(link string) (func(), error)

	selfCheck func(context.Context) webui.BuildInfo
	checked   chan struct{} // closed once build is final
	buildMu   sync.Mutex
	build     webui.BuildInfo

	// Set by Run before the first request.
	pub    gluonsig.PublicKey
	host   string // the only accepted Host header
	base   string // secret first part of every path
	system string // GOOS, changed by tests
	auth   *auth
	stop   context.CancelFunc

	catMu sync.Mutex
	cat   *catalog.Catalog

	revMu   sync.Mutex
	reviews map[string]*review

	signMu sync.Mutex
	signed map[string]gluonsig.Signature // by body hash, so that the key is used once per manifest
}

// New checks the configuration. It does not read the key yet.
func New(o Options) (*Server, error) {
	if o.Config == nil {
		return nil, errors.New("localui: no configuration")
	}
	if len(o.Destinations) == 0 {
		return nil, errors.New("localui: no destination configured")
	}
	keys, err := keysource.New(o.Config.KeyFile, o.Config.KeyCommand)
	if err != nil {
		return nil, fmt.Errorf("localui: %w", err)
	}
	port, err := listenPort(o.Config.Listen)
	if err != nil {
		return nil, fmt.Errorf("localui: %w", err)
	}
	log := o.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	var named []string
	for _, d := range o.Config.Destinations {
		named = append(named, d.Manifests...)
	}
	s := &Server{
		policies: o.Policies, dests: o.Destinations, ignore: o.Config.Ignore, named: named, hint: o.Hint,
		log: log, keys: keys, port: port, system: runtime.GOOS,
		out: os.Stdout, idle: defaultIdle, now: time.Now, render: webui.Render,
		reviews: map[string]*review{}, signed: map[string]gluonsig.Signature{},

		source: o.Config.Source(), changes: changes.Client{}.Compare, site: changes.Client{}.Site,
		confs: map[string]map[string]manifest.Policy{},

		open: o.Open, selfCheck: o.SelfCheck, checked: make(chan struct{}),
		build: webui.BuildInfo{Version: o.Version, State: buildChecking},
	}
	if o.SelfCheck == nil {
		s.build.State = buildDevelopment
		close(s.checked)
	}
	return s, nil
}

// listenPort accepts only loopback addresses; 0 means a random port.
func listenPort(listen string) (int, error) {
	if listen == "" {
		return 0, nil
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 0, fmt.Errorf("listen address %q: %w", listen, err)
	}
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return 0, fmt.Errorf("listen address %q is not loopback: use 127.0.0.1:PORT", listen)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("listen address %q: bad port", listen)
	}
	return int(n), nil
}

// noAddress reports that the system has no such address. Windows has numbers of its own for that.
func noAddress(err error) bool {
	for _, code := range []syscall.Errno{syscall.EADDRNOTAVAIL, syscall.EAFNOSUPPORT, 10049, 10047} {
		if errors.Is(err, code) {
			return true
		}
	}
	return false
}

// hostName is the name in the address bar. macOS, and with it Safari, does not know names below .localhost.
func hostName(system string) string {
	if system == "darwin" {
		return "127.0.0.1"
	}
	return "fw-" + randomHex(16) + ".localhost"
}

type listenFunc func(network, address string) (net.Listener, error)

// listenLoopback takes the same port on both loopback addresses. A browser may try either for
// a .localhost name, so a free one would let another local user receive our requests.
func listenLoopback(port int, listen listenFunc) ([]net.Listener, int, error) {
	for attempt := 0; ; attempt++ {
		v4, err := listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			return nil, 0, fmt.Errorf("listen: %w", err)
		}
		got := v4.Addr().(*net.TCPAddr).Port
		v6, err := listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(got)))
		switch {
		case err == nil:
			return []net.Listener{v4, v6}, got, nil
		case noAddress(err):
			return []net.Listener{v4}, got, nil // no IPv6 loopback, so nobody else can use it
		}
		v4.Close()
		if port != 0 || attempt >= 9 {
			return nil, 0, fmt.Errorf("port %d is taken on ::1, not starting: %w", got, err)
		}
	}
}

// Run reads the public key, prints the one-time URL and serves until ctx ends, the user
// quits or nothing happens for the idle time. It can be called once.
func (s *Server) Run(ctx context.Context) error {
	if s.auth != nil {
		return errors.New("localui: already run")
	}
	if err := keysource.HardenProcess(); err != nil {
		s.log.Warn("the process could not be hardened", "error", err)
	}
	pub, err := s.keys.Public(ctx)
	if err != nil {
		return fmt.Errorf("localui: %w", err)
	}
	s.pub = pub
	listeners, port, err := listenLoopback(s.port, net.Listen)
	if err != nil {
		return fmt.Errorf("localui: %w", err)
	}
	// Cookies ignore ports. A secret path and host name keep ours away from other local web servers.
	s.host, s.base = hostName(s.system)+":"+strconv.Itoa(port), "/"+randomHex(16)
	s.auth = newAuth(port)
	ctx, s.stop = context.WithCancel(ctx)
	defer s.stop()
	link := fmt.Sprintf("http://%s%s/?token=%s", s.host, s.base, s.auth.token)
	fmt.Fprintf(s.out, "Open this link once, in your own browser:\n\n  %s\n\nThen enter this code there: %s\n"+
		"This is the only thing you ever type in. Never enter or upload your private key.\n\n", link, s.auth.code)
	if s.open != nil {
		cleanup, err := s.open(link)
		defer cleanup()
		if err != nil {
			fmt.Fprintf(s.out, "The browser was not opened (%v), use the link above.\n\n", err)
		} else {
			fmt.Fprint(s.out, "Your browser should open it now. If not, use the link above.\n\n")
		}
	}
	if s.selfCheck != nil {
		go s.checkBuild(ctx)
	}
	return s.serve(ctx, listeners)
}

func (s *Server) serve(ctx context.Context, listeners []net.Listener) error {
	idle := time.AfterFunc(s.idle, func() {
		s.log.Info("idle for too long, exiting")
		s.stop()
	})
	defer idle.Stop()
	srv := &http.Server{
		Handler:                      s.handler(func() { idle.Reset(s.idle) }),
		ReadHeaderTimeout:            10 * time.Second,
		ReadTimeout:                  30 * time.Second,
		IdleTimeout:                  time.Minute,
		MaxHeaderBytes:               16 << 10,
		DisableGeneralOptionsHandler: true,
		ErrorLog:                     slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	failed := make(chan error, len(listeners))
	for _, l := range listeners {
		go func() { failed <- srv.Serve(l) }()
	}
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-failed:
	}
	end, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(end); err != nil {
		srv.Close()
		return fmt.Errorf("localui: shutdown: %w", err)
	}
	if serveErr != nil {
		return fmt.Errorf("localui: serve: %w", serveErr)
	}
	return nil
}
