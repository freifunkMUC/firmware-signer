package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/freifunkMUC/firmware-signer/communities"
	"github.com/freifunkMUC/firmware-signer/internal/config"
)

// runInit writes a configuration for a known community. Without -refresh it never replaces a file; it never touches a key.
func runInit(ctx context.Context, e env, args []string) error {
	fs := newFlagSet(e, "init")
	file := fs.String("config", "", "configuration file to write (env "+configEnv+" with -refresh)")
	again := fs.Bool("refresh", false, "compare the manifests in the configuration with those of the known communities, and ask before changing it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *again {
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
		path, err := configPath(*file, e.getenv)
		if err != nil {
			return err
		}
		return refresh(ctx, e, path)
	}
	all, err := communities.All()
	if err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(e.stdout, "Known communities, use one with: firmware-signer init <name>")
		for _, c := range all {
			fmt.Fprintf(e.stdout, "  %-12s %s, %s\n", c.ID, clean(c.Name), clean(c.Website))
		}
		return nil
	}
	i := slices.IndexFunc(all, func(c communities.Community) bool { return c.ID == fs.Arg(0) })
	if i < 0 || fs.NArg() > 1 {
		return fmt.Errorf("unknown community %q, \"firmware-signer init\" lists them", fs.Arg(0))
	}
	if *file == "" {
		if *file, err = config.DefaultPath(); err != nil {
			return err
		}
	}
	target, err := filepath.Abs(*file)
	if err != nil {
		return err
	}
	return writeCommunity(ctx, e.stdout, all[i].Config, target)
}

func writeCommunity(ctx context.Context, out io.Writer, c config.Config, target string) error {
	dir := filepath.Dir(target)
	site := filepath.Join(dir, "site.conf")
	for _, p := range []string{target, site} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s exists already, nothing was changed", p)
		}
	}
	address := c.SiteConf
	data, policies, err := config.FetchSiteConf(ctx, address)
	if err != nil {
		return err
	}
	// A copy: whoever takes over the repository later cannot change the rules used here.
	c.SiteConf, c.KeyFile = site, filepath.Join(dir, "secret")
	text, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if st, err := os.Stat(dir); err != nil {
		return err
	} else if runtime.GOOS != "windows" && st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by others, use a directory of your own", dir)
	}
	if err := create(site, data); err != nil {
		return err
	}
	if err := create(target, append(text, '\n')); err != nil {
		return err
	}
	fmt.Fprintf(out, "Written: %s\n         %s, a copy of %s\n\nWho may sign:\n", target, site, address)
	for _, name := range slices.Sorted(maps.Keys(policies)) {
		p := policies[name]
		fmt.Fprintf(out, "  %s: %d of these %d\n", clean(name), p.Good, len(p.Signers))
		for _, s := range p.Signers {
			fmt.Fprintf(out, "    %s  %s\n", s.Key.String()[:16], clean(s.Name))
		}
		if len(p.Unusable) > 0 {
			fmt.Fprintf(out, "    not valid, routers skip them: %s\n", cleanList(p.Unusable))
		}
	}
	fmt.Fprintf(out, "\nCompare the keys with the others: the names are only comments, anybody can write them. Then keep the copy, and replace the copy only after they confirmed a change.\nYour key is expected in %s, readable by you only.\n", c.KeyFile)
	return nil
}

func create(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}
