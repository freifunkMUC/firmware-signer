package main

import (
	"context"
	"fmt"
	"slices"

	"github.com/freifunkMUC/firmware-signer/internal/catalog"
	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/dest"
	"github.com/freifunkMUC/firmware-signer/internal/localui"
	"github.com/freifunkMUC/firmware-signer/internal/manifest"
	"github.com/freifunkMUC/firmware-signer/internal/webui"
)

const configEnv = "FIRMWARE_SIGNER_CONFIG"

// client is what ui and status need on the signer's device.
type client struct {
	config       *config.Config
	policies     map[string]manifest.Policy
	destinations []dest.Destination
}

func configPath(flagValue string, getenv func(string) string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if p := getenv(configEnv); p != "" {
		return p, nil
	}
	return config.DefaultPath()
}

func loadClient(ctx context.Context, path string) (*client, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("load configuration: %w", err)
	}
	policies, err := config.LoadPolicies(ctx, cfg.SiteConf)
	if err != nil {
		return nil, fmt.Errorf("load site.conf: %w", err)
	}
	// Without policies nothing can be missing, which would read as "all signed".
	if len(policies) == 0 {
		return nil, fmt.Errorf("site.conf %q has no branch with signers", cfg.SiteConf)
	}
	if len(cfg.Destinations) == 0 {
		return nil, fmt.Errorf("no destinations in %q", path)
	}
	c := &client{config: cfg, policies: policies}
	for _, d := range cfg.Destinations {
		// An ignored manifest that is gone must not fail the destination. An empty list would mean all of them.
		if wanted := slices.DeleteFunc(slices.Clone(d.Manifests), func(m string) bool { return catalog.Ignored(m, cfg.Ignore) }); len(wanted) > 0 {
			d.Manifests = wanted
		}
		destination, err := dest.New(d, policies)
		if err != nil {
			return nil, fmt.Errorf("destination %q: %w", d.Name, err)
		}
		c.destinations = append(c.destinations, destination)
	}
	return c, nil
}

func runUI(ctx context.Context, e env, args []string) error {
	fs := newFlagSet(e, "ui")
	flagPath := fs.String("config", "", "configuration file (env "+configEnv+")")
	noSelfCheck := fs.Bool("no-self-check", false, "do not ask GitHub whether this is an unchanged release")
	noBrowser := fs.Bool("no-browser", false, "only print the address, do not open the browser")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	path, err := configPath(*flagPath, e.getenv)
	if err != nil {
		return err
	}
	c, err := loadClient(ctx, path)
	if err != nil {
		return err
	}
	logger := newLogger(e.stderr)
	opts := localui.Options{
		Config:       c.config,
		Policies:     c.policies,
		Destinations: c.destinations,
		Logger:       logger,
		Version:      buildVersion(),
		Hint:         manifestHint(c.config, path),
	}
	if !*noBrowser {
		opts.Open = e.open
	}
	if !*noSelfCheck {
		opts.SelfCheck = func(ctx context.Context) webui.BuildInfo {
			return webui.BuildInfo(e.selfCheck(ctx, buildVersion()))
		}
	}
	server, err := localui.New(opts)
	if err != nil {
		return fmt.Errorf("start the interface: %w", err)
	}
	return server.Run(ctx)
}
