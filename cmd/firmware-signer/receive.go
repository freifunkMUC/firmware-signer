package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/receiver"
)

const (
	rootEnv     = "FIRMWARE_SIGNER_ROOT"
	listenEnv   = "FIRMWARE_SIGNER_LISTEN"
	siteConfEnv = "FIRMWARE_SIGNER_SITE_CONF"
	proxiesEnv  = "FIRMWARE_SIGNER_TRUSTED_PROXIES"

	defaultListen   = "127.0.0.1:8377"
	shutdownTimeout = 10 * time.Second
	stdioTimeout    = 2 * time.Minute
)

type receiveSettings struct {
	root, siteConf, listen string
	proxies                []netip.Prefix
}

func envOr(getenv func(string) string, key, fallback string) string {
	if v := getenv(key); v != "" {
		return v
	}
	return fallback
}

func storeFlags(fs *flag.FlagSet, getenv func(string) string, s *receiveSettings) {
	fs.StringVar(&s.root, "root", getenv(rootEnv), "firmware directory (env "+rootEnv+")")
	fs.StringVar(&s.siteConf, "site-conf", getenv(siteConfEnv), "local site.conf with the allowed keys (env "+siteConfEnv+")")
}

func (s receiveSettings) check() error {
	if s.root == "" {
		return errors.New("no firmware directory: set -root or " + rootEnv)
	}
	if s.siteConf == "" {
		return errors.New("no site.conf: set -site-conf or " + siteConfEnv)
	}
	// Whoever controls site.conf chooses the keys, so it is never fetched.
	if strings.Contains(s.siteConf, "://") {
		return errors.New("site.conf must be a local file")
	}
	return nil
}

func parseReceive(e env, args []string) (receiveSettings, error) {
	var s receiveSettings
	fs := newFlagSet(e, "receive")
	storeFlags(fs, e.getenv, &s)
	fs.StringVar(&s.listen, "listen", envOr(e.getenv, listenEnv, defaultListen), "listen address (env "+listenEnv+")")
	proxies := fs.String("trusted-proxies", e.getenv(proxiesEnv),
		"comma separated addresses or prefixes of the TLS proxy (env "+proxiesEnv+")")
	if err := parseFlags(fs, args); err != nil {
		return s, err
	}
	var err error
	if s.proxies, err = parsePrefixes(*proxies); err != nil {
		return s, fmt.Errorf("trusted proxies: %w", err)
	}
	return s, s.check()
}

func parsePrefixes(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, field := range strings.Split(list, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if addr, err := netip.ParseAddr(field); err == nil && addr.Zone() == "" {
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(field)
		if err != nil {
			return nil, fmt.Errorf("%q is neither an address nor a prefix", field)
		}
		// Trusting everyone lets any caller invent its address.
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("%q trusts every address", field)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func openStore(ctx context.Context, s receiveSettings) (*receiver.Store, error) {
	policies, err := config.LoadPolicies(ctx, s.siteConf)
	if err != nil {
		return nil, fmt.Errorf("load site.conf: %w", err)
	}
	if len(policies) == 0 {
		return nil, errors.New("site.conf has no branch with signers")
	}
	store, err := receiver.NewStore(s.root, policies)
	if err != nil {
		return nil, fmt.Errorf("open firmware directory: %w", err)
	}
	return store, nil
}

// reloadable swaps the handler on reload and keeps the old one if building fails.
type reloadable struct {
	build   func() (http.Handler, error)
	current atomic.Pointer[http.Handler]
	// writes keeps two stores from appending to one file during a swap.
	writes sync.RWMutex
}

func newReloadable(build func() (http.Handler, error)) (*reloadable, error) {
	r := &reloadable{build: build}
	return r, r.reload()
}

func (r *reloadable) reload() error {
	h, err := r.build()
	if err != nil {
		return err
	}
	r.writes.Lock()
	defer r.writes.Unlock()
	r.current.Store(&h)
	return nil
}

func (r *reloadable) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		r.writes.RLock()
		defer r.writes.RUnlock()
	}
	(*r.current.Load()).ServeHTTP(w, req)
}

func newHTTPServer(h http.Handler, logger *slog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      time.Minute,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
}

// serve runs until ctx ends and then lets running requests finish.
func serve(ctx context.Context, srv *http.Server, ln net.Listener) error {
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(stopCtx); err != nil {
		return errors.Join(fmt.Errorf("shut down: %w", err), srv.Close())
	}
	return nil
}

func reloadOn(ctx context.Context, signals <-chan os.Signal, r *reloadable, logger *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			if err := r.reload(); err != nil {
				logger.Error("reload failed, keeping the old policies", "error", err)
				continue
			}
			logger.Info("policies reloaded")
		}
	}
}

func runReceive(ctx context.Context, e env, args []string) error {
	s, err := parseReceive(e, args)
	if err != nil {
		return err
	}
	logger := newLogger(e.stderr)
	// Before the first load, so that an early SIGHUP does not kill the process.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	handler, err := newReloadable(func() (http.Handler, error) {
		store, err := openStore(ctx, s)
		if err != nil {
			return nil, err
		}
		return receiver.Handler(store, receiver.Options{TrustedProxies: s.proxies, Logger: logger}), nil
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	logger.Info("receiving signatures", "listen", ln.Addr().String(), "root", s.root)
	go reloadOn(ctx, hup, handler, logger)
	return serve(ctx, newHTTPServer(handler, logger), ln)
}

func runStdio(ctx context.Context, e env, args []string) error {
	var s receiveSettings
	fs := newFlagSet(e, "receive-stdio")
	storeFlags(fs, e.getenv, &s)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := s.check(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, stdioTimeout)
	defer cancel()
	logger, err := e.syslog()
	if err != nil {
		return errors.New("this server has no syslog, but every signature has to be logged")
	}
	store, err := openStore(ctx, s)
	if err != nil {
		logger.Error("receive-stdio cannot start", "error", err)
		return errors.New("this receiver is not set up correctly, see the server's log")
	}
	store.SetAuditLogger(logger)
	return receiver.ServeStdio(ctx, store, e.stdin, e.stdout)
}
