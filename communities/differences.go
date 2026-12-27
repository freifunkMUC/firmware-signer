package communities

import (
	"slices"
	"strings"

	"github.com/freifunkMUC/firmware-signer/internal/config"
)

// Difference is a web destination that reads other manifests than the settings of its community name.
type Difference struct {
	Community   Community
	Destination int // index in the configuration
	Manifests   []string
	Added       []string // only in the settings of the community
	Removed     []string // only in the configuration
}

// Differences compares the destinations with those of the known communities, by their address.
func Differences(destinations []config.Destination, known []Community) []Difference {
	var out []Difference
	for i, d := range destinations {
		if d.Type != config.TypeWeb {
			continue
		}
		for _, c := range known {
			for _, k := range c.Config.Destinations {
				if k.Type != d.Type || strings.TrimRight(k.URL, "/") != strings.TrimRight(d.URL, "/") {
					continue
				}
				diff := Difference{c, i, k.Manifests, without(k.Manifests, d.Manifests), without(d.Manifests, k.Manifests)}
				if len(diff.Added)+len(diff.Removed) > 0 {
					out = append(out, diff)
				}
			}
		}
	}
	return out
}

func without(all, drop []string) []string {
	return slices.DeleteFunc(slices.Clone(all), func(s string) bool { return slices.Contains(drop, s) })
}
