package main

import (
	"context"
	"fmt"

	"github.com/freifunkMUC/firmware-signer/internal/selfcheck"
)

const selfCheckCaveat = "A manipulated program can print anything here. " +
	"packaging/run-verified.sh checks from outside, see docs/install.md."

func runSelfCheck(ctx context.Context, e env, args []string) (int, error) {
	if err := parseFlags(newFlagSet(e, "self-check"), args); err != nil {
		return exitError, err
	}
	r := e.selfCheck(ctx, buildVersion())
	_, err := fmt.Fprintf(e.stdout, "state:   %s\ndetail:  %s\nversion: %s\nsha256:  %s\nrelease: %s\n\n%s\n",
		clean(r.State), clean(r.Detail), clean(r.Version), clean(r.SHA256), clean(r.ReleaseURL), selfCheckCaveat)
	if err != nil {
		return exitError, fmt.Errorf("write the result: %w", err)
	}
	if r.Newest != "" {
		fmt.Fprintf(e.stdout, "\n%s is available, install it with: firmware-signer update\n", clean(r.Newest))
	}
	if r.State != selfcheck.Release {
		return exitNotRelease, nil
	}
	return exitOK, nil
}
