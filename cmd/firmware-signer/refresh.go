package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/freifunkMUC/firmware-signer/communities"
	"github.com/freifunkMUC/firmware-signer/internal/config"
)

// manifestHint tells the user of a configuration that reads other manifests than its community names.
func manifestHint(c *config.Config) string {
	known, err := communities.All()
	if err != nil {
		return ""
	}
	for _, d := range communities.Differences(c.Destinations, known) {
		return fmt.Sprintf("Your configuration reads other manifests than this program knows for %s: %d are missing, %d are extra. "+
			"To compare and take them over, quit and run: firmware-signer init -refresh", d.Community.Name, len(d.Added), len(d.Removed))
	}
	return ""
}

// refresh takes over the manifest lists of the known communities after a question. It touches nothing else.
func refresh(e env, file string) error {
	if _, err := config.Load(file); err != nil {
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
	known, err := communities.All()
	if err != nil {
		return err
	}
	diffs := communities.Differences(c.Destinations, known)
	if len(diffs) == 0 {
		fmt.Fprintln(e.stdout, "The manifests are those this program knows. Nothing to do.")
		return nil
	}
	for _, d := range diffs {
		old := &c.Destinations[d.Destination]
		fmt.Fprintf(e.stdout, "%s, destination %s:\n", clean(d.Community.Name), clean(old.Name))
		for _, m := range d.Added {
			fmt.Fprintln(e.stdout, "  +", clean(m))
		}
		for _, m := range d.Removed {
			fmt.Fprintln(e.stdout, "  -", clean(m))
		}
		old.Manifests = d.Manifests
	}
	fmt.Fprintf(e.stdout, "Change %s? [y/N] ", file)
	line, _ := bufio.NewReader(e.stdin).ReadString('\n')
	if line = strings.ToLower(strings.TrimSpace(line)); line != "y" && line != "yes" {
		fmt.Fprintln(e.stdout, "Nothing was changed.")
		return nil
	}
	if err := c.Validate(); err != nil {
		return err
	}
	text, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return swap(file, append(text, '\n'))
}

// swap replaces a file in one step.
func swap(file string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".config-*") // readable by the user only
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), file)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}
