// Command firmware-signer signs Gluon autoupdater manifests and receives the signatures.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"syscall"

	"github.com/freifunkMUC/firmware-signer/internal/selfcheck"
	"github.com/freifunkMUC/firmware-signer/internal/update"
)

// Exit codes. 1 is "not as hoped" of status, self-check and update -check, 2 an error.
const (
	exitOK         = 0
	exitMissing    = 1
	exitNotRelease = 1
	exitAvailable  = 1
	exitError      = 2
)

const usage = `usage: firmware-signer <command> [flags]

commands:
  init           write a configuration for a known community, without a name: list them
  ui             sign manifests in a local web interface
  status         show missing signatures (exit 1 if any, 2 on errors)
  receive        accept signatures over HTTP on a firmware server
  receive-stdio  accept one signature request on stdin (SSH forced command)
  launcher       add a starter to the application menu
  self-check     compare this program with its GitHub release (exit 0 only if it matches)
  update         replace this program with a newer release, after checking it and asking you
  version        print the version

"firmware-signer <command> -h" lists the flags of a command.
`

type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) string
	selfCheck      func(context.Context, string) selfcheck.Result
	open           func(link string) (func(), error) // shows the link in a browser, returns the cleanup
	syslog         func() (*slog.Logger, error)      // where receive-stdio logs, never to the caller
	update         func(u update.Updater, ctx context.Context, file string) error
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// A second signal ends a process that is stuck, for example reading stdin.
	context.AfterFunc(ctx, stop)
	code := run(ctx, env{os.Stdin, os.Stdout, os.Stderr, os.Getenv, selfcheck.Check, openBrowser, openSyslog, update.Updater.Run}, os.Args[1:])
	stop()
	os.Exit(code)
}

func run(ctx context.Context, e env, args []string) int {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		return exitError
	}
	cmd, rest := args[0], args[1:]
	var err error
	code := exitOK
	switch cmd {
	case "init":
		err = runInit(ctx, e, rest)
	case "ui":
		err = runUI(ctx, e, rest)
	case "launcher":
		err = runLauncher(e, rest)
	case "status":
		code, err = runStatus(ctx, e, rest)
	case "receive":
		err = runReceive(ctx, e, rest)
	case "receive-stdio":
		err = runStdio(ctx, e, rest)
	case "self-check":
		code, err = runSelfCheck(ctx, e, rest)
	case "update":
		code, err = runUpdate(ctx, e, rest)
	case "version", "-version", "--version":
		err = runVersion(e, rest)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(e.stdout, usage)
	default:
		fmt.Fprintf(e.stderr, "firmware-signer: unknown command %q\n%s", cmd, usage)
		return exitError
	}
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case cmd == "ui" && ctx.Err() != nil && errors.Is(err, context.Canceled):
		return exitOK
	case err != nil:
		fmt.Fprintf(e.stderr, "firmware-signer %s: %s\n", cmd, clean(err.Error()))
		return exitError
	}
	return code
}

func newFlagSet(e env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet("firmware-signer "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	return fs
}

// parseFlags refuses positional arguments: a mistyped flag must not be ignored.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, nil))
}

func runVersion(e env, args []string) error {
	if err := parseFlags(newFlagSet(e, "version"), args); err != nil {
		return err
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return errors.New("no build information")
	}
	fmt.Fprintln(e.stdout, versionString(info))
	return nil
}

func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		return info.Main.Version
	}
	return ""
}

func versionString(info *debug.BuildInfo) string {
	version := info.Main.Version
	if version == "" {
		version = "(devel)"
	}
	settings := map[string]string{}
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}
	out := "firmware-signer " + version
	if rev := settings["vcs.revision"]; rev != "" {
		out += " commit " + rev
		if settings["vcs.modified"] == "true" {
			out += " (modified)"
		}
	}
	return fmt.Sprintf("%s %s %s/%s", out, info.GoVersion, runtime.GOOS, runtime.GOARCH)
}
