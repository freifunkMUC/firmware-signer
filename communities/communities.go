// Package communities holds ready-made settings. They are only copied into a new configuration by "init". Of a later
// change here only the list of manifests reaches somebody who already signs, and only after "init -refresh" asked.
package communities

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/freifunkMUC/firmware-signer/internal/config"
)

//go:embed *.json
var files embed.FS

var idPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// Community is one file.
type Community struct {
	ID      string        `json:"-"`
	Name    string        `json:"name"`
	Website string        `json:"website"`
	Config  config.Config `json:"config"`
}

// All returns the communities ordered by ID.
func All() ([]Community, error) {
	entries, err := files.ReadDir(".")
	if err != nil {
		return nil, err
	}
	var out []Community
	for _, e := range entries {
		data, err := files.ReadFile(e.Name())
		if err != nil {
			return nil, err
		}
		c, err := parse(strings.TrimSuffix(e.Name(), ".json"), data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		out = append(out, c)
	}
	return out, nil
}

func parse(id string, data []byte) (Community, error) {
	c := Community{ID: id}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return c, errors.New("content after the settings")
	}
	return c, c.check()
}

// check allows only what cannot touch the key or the device of whoever uses the settings.
func (c Community) check() error {
	switch {
	case !idPattern.MatchString(c.ID):
		return errors.New("the file name must be lower case letters and digits")
	case strings.TrimSpace(c.Name) == "" || !strings.HasPrefix(c.Website, "https://"):
		return errors.New("name and an https website are required")
	case c.Config.KeyFile != "" || len(c.Config.KeyCommand) > 0 || c.Config.Listen != "":
		return errors.New("key_file, key_command and listen belong to the signer")
	case !strings.HasPrefix(c.Config.SiteConf, "https://"):
		return errors.New("site_conf must be an https address")
	}
	for _, d := range c.Config.Destinations {
		if d.Type != config.TypeHTTP && d.Type != config.TypeWeb || !strings.HasPrefix(d.URL, "https://") {
			return fmt.Errorf("destination %s: only http and web with an https url", d.Name)
		}
		if d.Connect != "" && !sameDomain(d.URL, d.Connect) {
			return fmt.Errorf("destination %s: connect must be a host name in the domain of the url", d.Name)
		}
	}
	return c.Config.Validate()
}

// sameDomain keeps a pinned address on the servers of the community: signer.example.org may be pinned to
// web1.example.org or web1.dc.example.org, not to an address, a port or another domain.
func sameDomain(raw, connect string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	_, domain, _ := strings.Cut(strings.ToLower(u.Hostname()), ".")
	return net.ParseIP(u.Hostname()) == nil && strings.Contains(domain, ".") && strings.HasSuffix(strings.ToLower(connect), "."+domain)
}
