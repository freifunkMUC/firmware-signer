// Package config loads the local configuration and the signing policies.
package config

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/freifunkMUC/firmware-signer/internal/changes"
)

// Destination types.
const (
	TypeHTTP = "http"
	TypeSSH  = "ssh"
	TypeDir  = "dir"
	TypeWeb  = "web"
)

// DefaultCommand is run on the remote side of an ssh destination.
const DefaultCommand = "firmware-signer receive-stdio"

const (
	defaultListen = "127.0.0.1:0"
	maxConfigSize = 1 << 20
)

// Destination is one place that holds manifests.
type Destination struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	URL     string `json:"url,omitempty"`
	Host    string `json:"host,omitempty"`
	Command string `json:"command,omitempty"`
	Dir     string `json:"dir,omitempty"`
	// Connect pins the address of an http destination; TLS still checks the name in URL.
	Connect string `json:"connect,omitempty"`
	// Manifests are the paths below URL to read. A plain web server needs them, a receiver lists all without them.
	Manifests []string `json:"manifests,omitempty"`
}

const maxWebManifests = 50

// Config is the content of the configuration file.
type Config struct {
	KeyFile      string        `json:"key_file,omitempty"`
	KeyCommand   []string      `json:"key_command,omitempty"`
	SiteConf     string        `json:"site_conf"`
	Listen       string        `json:"listen,omitempty"`
	Destinations []Destination `json:"destinations"`
	Ignore       []string      `json:"ignore,omitempty"`
	// SourceRepo is the repository whose tags are the firmware versions, see changes.Source.
	SourceRepo string `json:"source_repo,omitempty"`
	SourceType string `json:"source_type,omitempty"`
	SourceTag  string `json:"source_tag,omitempty"`
	SourceDir  string `json:"source_dir,omitempty"`
}

var (
	namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// No leading dash (ssh option injection), no spaces, no slashes (ssh:// form).
	hostPattern = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9._-]*@)?[A-Za-z0-9_:][A-Za-z0-9._:%-]*$`)
)

// Source combines the source_ settings.
func (c *Config) Source() changes.Source {
	return changes.Source{Repo: c.SourceRepo, Type: c.SourceType, Tag: c.SourceTag, Dir: c.SourceDir}
}

// DefaultPath is $XDG_CONFIG_HOME/firmware-signer/config.json or the system's equivalent.
func DefaultPath() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(dir) {
		var err error
		if dir, err = os.UserConfigDir(); err != nil {
			return "", fmt.Errorf("locate configuration directory: %w", err)
		}
	}
	return filepath.Join(dir, "firmware-signer", "config.json"), nil
}

// Load reads and validates the configuration; an empty path means DefaultPath.
func Load(file string) (*Config, error) {
	if file == "" {
		var err error
		if file, err = DefaultPath(); err != nil {
			return nil, err
		}
	}
	data, err := readLimited(file, maxConfigSize)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("configuration file %s does not exist: %w", file, err)
	}
	if err != nil {
		return nil, fmt.Errorf("read configuration: %w", err)
	}
	c, err := parse(data)
	if err != nil {
		return nil, fmt.Errorf("configuration %s: %w", file, err)
	}
	return c, nil
}

func readLimited(file string, limit int64) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", file)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", file, limit)
	}
	return data, nil
}

func parse(data []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	c := new(Config)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the JSON object")
	}
	if c.Listen == "" {
		c.Listen = defaultListen
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	c.expandHome()
	return c, nil
}

// Validate checks settings that were not read by Load.
func (c Config) Validate() error {
	c.Listen = cmp.Or(c.Listen, defaultListen)
	return c.validate()
}

func (c *Config) validate() error {
	if c.KeyFile != "" && len(c.KeyCommand) > 0 {
		return errors.New("set either key_file or key_command, not both")
	}
	if len(c.KeyCommand) > 0 && c.KeyCommand[0] == "" {
		return errors.New("key_command: the first element must name a program")
	}
	if err := checkSiteConf(c.SiteConf); err != nil {
		return fmt.Errorf("site_conf: %w", err)
	}
	if err := checkListen(c.Listen); err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if err := c.Source().Check(); err != nil {
		return err
	}
	for _, pattern := range c.Ignore {
		if _, err := path.Match(pattern, ""); err != nil || pattern == "" {
			return fmt.Errorf("ignore: invalid pattern %q", pattern)
		}
	}
	return c.validateDestinations()
}

func (c *Config) validateDestinations() error {
	if len(c.Destinations) == 0 {
		return errors.New("destinations: at least one is required")
	}
	seen := map[string]bool{}
	for i, d := range c.Destinations {
		if err := d.Validate(); err != nil {
			return fmt.Errorf("destination %d: %w", i+1, err)
		}
		if seen[strings.ToLower(d.Name)] {
			return fmt.Errorf("destination %d: name %q is used twice", i+1, d.Name)
		}
		seen[strings.ToLower(d.Name)] = true
	}
	return nil
}

// Validate checks one destination.
func (d Destination) Validate() error {
	if !namePattern.MatchString(d.Name) {
		return fmt.Errorf("invalid name %q (letters, digits, dot, dash, underscore)", d.Name)
	}
	var allowed []string
	var err error
	switch d.Type {
	case TypeHTTP:
		allowed, err = []string{"url", "connect", "manifests"}, d.checkHTTP()
		if err == nil && len(d.Manifests) > maxWebManifests {
			err = fmt.Errorf("manifests must name at most %d paths", maxWebManifests)
		}
	case TypeSSH:
		allowed, err = []string{"host", "command"}, d.checkSSH()
	case TypeWeb:
		allowed, err = []string{"url", "connect", "manifests"}, d.checkHTTP()
		if err == nil && (len(d.Manifests) == 0 || len(d.Manifests) > maxWebManifests) {
			err = fmt.Errorf("manifests must name 1 to %d paths below url", maxWebManifests)
		}
	case TypeDir:
		allowed = []string{"dir"}
		if d.Dir == "" {
			err = errors.New("dir is required")
		}
	default:
		return fmt.Errorf("%s: unknown type %q (http, ssh, dir or web)", d.Name, d.Type)
	}
	if err == nil {
		err = d.checkUnused(allowed)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", d.Name, err)
	}
	return nil
}

func (d Destination) checkUnused(allowed []string) error {
	fields := map[string]string{"url": d.URL, "host": d.Host, "command": d.Command, "dir": d.Dir, "connect": d.Connect, "manifests": strings.Join(d.Manifests, " ")}
	for _, name := range allowed {
		delete(fields, name)
	}
	for name, value := range fields {
		if value != "" {
			return fmt.Errorf("%s does not apply to type %s", name, d.Type)
		}
	}
	return nil
}

func (d Destination) checkHTTP() error {
	u, err := url.Parse(d.URL)
	if err != nil || u.Hostname() == "" || u.Opaque != "" {
		return errors.New("url must be an https URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return errors.New("url must not contain user, query or fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return errors.New("url must use https (http is only allowed for loopback addresses)")
	}
	if d.Connect == "" {
		return nil
	}
	if u.Scheme != "https" {
		return errors.New("connect needs an https url")
	}
	return checkConnect(d.Connect)
}

// checkConnect accepts host, ip, host:port and [ipv6]:port.
func checkConnect(s string) error {
	host := s
	if h, port, err := net.SplitHostPort(s); err == nil {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return errors.New("connect: invalid port")
		}
		host = h
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if !namePattern.MatchString(host) {
		return errors.New("connect must be an address or host name with an optional port")
	}
	return nil
}

func (d Destination) checkSSH() error {
	if !hostPattern.MatchString(d.Host) {
		return fmt.Errorf("invalid host %q", d.Host)
	}
	if strings.HasPrefix(d.Command, "-") || strings.ContainsFunc(d.Command, unicode.IsControl) {
		return errors.New("command must not start with a dash or contain control characters")
	}
	return nil
}

func isLoopback(host string) bool {
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// checkListen wants an IP literal, since a name could resolve to a public address.
func checkListen(s string) error {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return fmt.Errorf("%q is not address:port", s)
	}
	if !isLoopback(host) {
		return fmt.Errorf("%q is not a loopback address such as 127.0.0.1", host)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

func checkSiteConf(s string) error {
	if s == "" {
		return errors.New("is required (https URL or file)")
	}
	if !strings.Contains(s, "://") {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return errors.New("must be an https URL without user or a local file")
	}
	return nil
}

func (c *Config) expandHome() {
	c.KeyFile = expandHome(c.KeyFile)
	c.SiteConf = expandHome(c.SiteConf)
	for i := range c.Destinations {
		c.Destinations[i].Dir = expandHome(c.Destinations[i].Dir)
	}
}

func expandHome(p string) string {
	rest, ok := strings.CutPrefix(p, "~/")
	if !ok {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return filepath.Join(home, rest)
}
