package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// launcherMark is in every file the launcher command writes. Files without it are never replaced.
const launcherMark = "written by: firmware-signer launcher"

type launcherFile struct {
	path, text string
	mode       os.FileMode
}

// runLauncher adds a starter to the application menu. It opens a terminal, because the code is shown there.
func runLauncher(e env, args []string) error {
	fs := newFlagSet(e, "launcher")
	fs.Usage = func() {
		fmt.Fprintln(e.stderr, "usage: firmware-signer launcher [command arguments...]\n\n"+
			"Adds a starter to the application menu. Without a command it starts this program with \"ui\".\n"+
			"Name the command with full paths to check the program before every start:\n\n"+
			"  firmware-signer launcher /path/to/run-verified.sh v1.0.0 /path/to/firmware-signer_linux_amd64 ui")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	command := fs.Args()
	if len(command) == 0 {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		// run-verified.sh starts a copy that is gone afterwards.
		if rel, err := filepath.Rel(os.TempDir(), exe); err == nil && filepath.IsLocal(rel) {
			return fmt.Errorf("%s is in a temporary directory: name the command to start, see \"firmware-signer launcher -h\"", exe)
		}
		command = []string{exe, "ui"}
	}
	if !filepath.IsAbs(command[0]) {
		return fmt.Errorf("%s: give the full path", command[0])
	}
	if st, err := os.Stat(command[0]); err != nil {
		return err
	} else if !st.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", command[0])
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	files, err := launcherFiles(runtime.GOOS, home, e.getenv, command)
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := f.check(); err != nil {
			return err
		}
	}
	for _, f := range files {
		if err := f.write(); err != nil {
			return err
		}
		fmt.Fprintln(e.stdout, "Written:", f.path)
	}
	fmt.Fprintf(e.stdout, "\nIt starts: %s\n", clean(strings.Join(command, " ")))
	return nil
}

func launcherFiles(system, home string, getenv func(string) string, command []string) ([]launcherFile, error) {
	for _, arg := range command {
		if strings.ContainsFunc(arg, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return nil, errors.New("control characters in the command")
		}
	}
	switch system {
	case "windows":
		text, err := batch(command)
		if err != nil {
			return nil, err
		}
		dir := getenv("AppData")
		if dir == "" {
			return nil, errors.New("AppData is not set")
		}
		return []launcherFile{{filepath.Join(dir, "Microsoft", "Windows", "Start Menu", "Programs", "Firmware Signer.cmd"), text, 0o700}}, nil
	case "darwin":
		return []launcherFile{{filepath.Join(home, "Applications", "Firmware Signer.command"), shell(command), 0o700}}, nil
	}
	data := getenv("XDG_DATA_HOME")
	if !filepath.IsAbs(data) {
		data = filepath.Join(home, ".local", "share")
	}
	script := filepath.Join(data, "firmware-signer", "start.sh")
	return []launcherFile{
		{script, shell(command), 0o700},
		{filepath.Join(data, "applications", "firmware-signer.desktop"), "[Desktop Entry]\n# " + launcherMark + "\n" +
			"Type=Application\nName=Firmware Signer\nComment=Sign Gluon firmware manifests on this device\n" +
			"Exec=" + desktopQuote(script) + "\nTerminal=true\nCategories=Utility;\n", 0o600},
	}, nil
}

// shell keeps the window open after an error, above all if the program was not the expected one.
func shell(command []string) string {
	quoted := make([]string, len(command))
	for i, arg := range command {
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
	}
	return "#!/bin/sh\n# " + launcherMark + "\n" + strings.Join(quoted, " ") + "\nstatus=$?\n" +
		"[ \"$status\" -eq 0 ] || { printf '\\nEnded with an error, see above. Press Enter to close.'; read -r _; }\nexit \"$status\"\n"
}

func batch(command []string) (string, error) {
	quoted := make([]string, len(command))
	for i, arg := range command {
		if strings.Contains(arg, `"`) {
			return "", errors.New("quotes in the command")
		}
		// Backslashes before the closing quote would escape it.
		tail := arg[len(strings.TrimRight(arg, `\`)):]
		quoted[i] = `"` + strings.ReplaceAll(arg, "%", "%%") + tail + `"`
	}
	return "@echo off\r\nchcp 65001 >nul\r\nrem " + launcherMark + "\r\n" + strings.Join(quoted, " ") + "\r\nif errorlevel 1 pause\r\n", nil
}

// desktopQuote follows the desktop entry specification: quoting inside a string value, which has escapes of its own.
func desktopQuote(arg string) string {
	arg = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", `$`, `\$`).Replace(arg)
	return strings.NewReplacer(`\`, `\\`, `%`, `%%`).Replace(`"` + arg + `"`)
}

// check refuses to replace anything this command did not write.
func (f launcherFile) check() error {
	st, err := os.Lstat(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode().IsRegular() && st.Size() < 1<<20 {
		if old, err := os.ReadFile(f.path); err == nil && strings.Contains(string(old), launcherMark) {
			return nil
		}
	}
	return fmt.Errorf("%s exists already and is not from this command, nothing was changed", f.path)
}

func (f launcherFile) write() error {
	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".firmware-signer-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(f.text)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), f.mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.path)
}
