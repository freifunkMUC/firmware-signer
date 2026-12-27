package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/freifunkMUC/firmware-signer/communities"
	"github.com/freifunkMUC/firmware-signer/internal/ask"
	"github.com/freifunkMUC/firmware-signer/internal/config"
)

// knownCommunities is replaced in tests.
var knownCommunities = communities.All

// manifestHint tells the user of a configuration that lacks manifests of its community. Extra ones are their choice.
func manifestHint(c *config.Config, file string) string {
	known, err := knownCommunities()
	if err != nil {
		return ""
	}
	if community, moved := communities.Moved(c, known); moved {
		return movedHint(community)
	}
	diffs, _ := communities.Differences(c, known)
	for _, d := range diffs {
		if len(d.Missing) > 0 {
			return fmt.Sprintf("%s has %d more manifests than your configuration reads. To see and add them, quit and run: "+
				"firmware-signer init -refresh -config %q. Those you do not want go into \"ignore\".", d.Community.Name, len(d.Missing), file)
		}
	}
	return ""
}

func movedHint(c communities.Community) string {
	return fmt.Sprintf("%s has other destinations now than your configuration. To use them, rename config.json and site.conf, "+
		"run: firmware-signer init %s, and copy your own settings back, such as key_command. Your key stays where it is.", c.Name, c.ID)
}

// refresh compares the manifests with those of the known communities and changes them after a question for each step.
// Everything else keeps its value.
func refresh(ctx context.Context, e env, file string) error {
	loaded, err := config.Load(file)
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(file); err == nil {
		file = resolved // keep a link to a file kept elsewhere
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var c config.Config // as written, Load fills in and expands settings
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	known, err := knownCommunities()
	if err != nil {
		return err
	}
	diffs, matched := communities.Differences(loaded, known)
	switch {
	case !matched:
		if community, moved := communities.Moved(loaded, known); moved {
			fmt.Fprintln(e.stdout, clean(movedHint(community)), "Nothing was changed.")
			return nil
		}
		fmt.Fprintln(e.stdout, "No destination with a list of manifests has the address of a community this program knows. Nothing was compared.")
		return nil
	case len(diffs) == 0:
		fmt.Fprintln(e.stdout, "The manifests are those this program knows. Nothing to do.")
		return nil
	}
	answers, changed := ask.New(e.stdin), false
	for _, d := range diffs {
		if ctx.Err() != nil {
			break
		}
		first := &c.Destinations[d.Destinations[0]]
		if list(e.stdout, d.Community.Name+" names these, your configuration does not:", "+", d.Missing) {
			fmt.Fprintf(e.stdout, "Add them to the destination %s? [y/N] ", clean(first.Name))
			if answers.Yes(ctx) {
				first.Manifests, changed = append(first.Manifests, d.Missing...), true
			}
		}
		if ctx.Err() == nil && list(e.stdout, "Only your configuration names these. They are outdated, or you added them:", "-", d.Extra) {
			fmt.Fprint(e.stdout, "Remove them? [y/N] ")
			if answers.Yes(ctx) {
				for _, i := range d.Destinations {
					own := &c.Destinations[i]
					own.Manifests = slices.DeleteFunc(own.Manifests, func(m string) bool { return slices.Contains(d.Extra, m) })
					if len(own.Manifests) == 0 { // an http destination would then show everything it has
						return fmt.Errorf("nothing was changed: destination %s would name no manifest any more", clean(own.Name))
					}
				}
				changed = true
			}
		}
	}
	if ctx.Err() != nil || !changed {
		fmt.Fprintln(e.stdout, "\nNothing was changed.")
		return ctx.Err()
	}
	if err := c.Validate(); err != nil {
		return fmt.Errorf("nothing was changed: %w", err)
	}
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false) // key_command stays readable
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(c); err != nil {
		return err
	}
	if err := swap(file, text.Bytes()); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "Written again: %s\n", file)
	return nil
}

func list(out io.Writer, title, mark string, manifests []string) bool {
	if len(manifests) == 0 {
		return false
	}
	fmt.Fprintln(out, clean(title))
	for _, m := range manifests {
		fmt.Fprintln(out, " ", mark, clean(m))
	}
	return true
}

// swap replaces a file in one step and keeps its mode.
func swap(file string, data []byte) error {
	st, err := os.Stat(file)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".config-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Chmod(f.Name(), st.Mode().Perm())
	}
	if err == nil {
		err = os.Rename(f.Name(), file)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
