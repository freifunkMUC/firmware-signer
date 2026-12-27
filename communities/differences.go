package communities

import (
	"net/url"
	"slices"
	"strings"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
	"github.com/freifunkMUC/firmware-signer/internal/config"
)

// Difference is a web server of a community from which the configuration reads other manifests than the community names.
type Difference struct {
	Community    Community
	Destinations []int    // of the configuration, all with the address of this server
	Missing      []string // named by the community, not in the configuration and not ignored there
	Extra        []string // only in the configuration: outdated, or added by the signer
}

// Differences compares the destinations that name manifests with those of the known communities, by type and address. Matched is false if
// there was nothing to compare.
func Differences(c *config.Config, known []Community) (out []Difference, matched bool) {
	for _, community := range known {
		for _, k := range community.Config.Destinations {
			if len(k.Manifests) == 0 {
				continue
			}
			d := Difference{Community: community}
			var have []string // together: somebody may have split the list
			for i, own := range c.Destinations {
				if own.Type == k.Type && len(own.Manifests) > 0 && address(own.URL) == address(k.URL) && strings.EqualFold(own.Connect, k.Connect) {
					d.Destinations = append(d.Destinations, i)
					have = append(have, own.Manifests...)
				}
			}
			if len(d.Destinations) == 0 {
				continue
			}
			matched = true
			d.Missing = slices.DeleteFunc(without(k.Manifests, have), func(m string) bool { return catalog.Ignored(m, c.Ignore) })
			d.Extra = without(have, k.Manifests)
			if len(d.Missing)+len(d.Extra) > 0 {
				out = append(out, d)
			}
		}
	}
	return out, matched
}

// Moved finds the community whose manifests the configuration names, but at none of the destinations the community has now.
func Moved(c *config.Config, known []Community) (Community, bool) {
	if _, matched := Differences(c, known); matched {
		return Community{}, false
	}
	for _, community := range known {
		for _, k := range community.Config.Destinations {
			for _, own := range c.Destinations {
				if slices.ContainsFunc(own.Manifests, func(m string) bool { return slices.Contains(k.Manifests, m) }) {
					return community, true
				}
			}
		}
	}
	return Community{}, false
}

// address makes different spellings of the same server equal.
func address(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	host := strings.ToLower(u.Host)
	switch strings.ToLower(u.Scheme) {
	case "https":
		host = strings.TrimSuffix(host, ":443")
	case "http":
		host = strings.TrimSuffix(host, ":80")
	}
	return strings.ToLower(u.Scheme) + "://" + host + strings.TrimRight(u.EscapedPath(), "/")
}

func without(all, drop []string) []string {
	return slices.DeleteFunc(slices.Clone(all), func(s string) bool { return slices.Contains(drop, s) })
}
