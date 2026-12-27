package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

// pageLifetime is how long the file with the link stays, if the program does not end before.
const pageLifetime = time.Minute

// The link is hexadecimal digits and a port, nothing in it needs escaping.
const page = `<!DOCTYPE html>
<html lang="en"><meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta http-equiv="refresh" content="0;url=%[1]s"><title>Firmware Signer</title>
<p><a href="%[1]s">Open Firmware Signer</a>, then enter the code from the terminal.</p></html>
`

// openBrowser shows the link in the user's browser and returns what cleans up. The browser gets the name of a file only
// this user can read: other users see command lines, and the link holds the host name that protects the session.
func openBrowser(link string) (func(), error) {
	command, err := browserCommand(runtime.GOOS, os.Getenv)
	if err != nil {
		return func() {}, err
	}
	return openWith(command, link)
}

func openWith(command []string, link string) (func(), error) {
	var dir string
	var err error
	switch runtime.GOOS {
	case "darwin":
		dir = os.TempDir() // one per user
	case "windows":
		dir, err = os.UserCacheDir() // private by its access list; the temporary directory may be shared
	default:
		dir, err = os.UserHomeDir() // browsers in a sandbox (snap) see neither /tmp nor hidden directories
	}
	if err != nil {
		return func() {}, err
	}
	f, err := os.CreateTemp(dir, "firmware-signer-*.html") // mode 0600
	if err != nil {
		return func() {}, err
	}
	remove := func() { os.Remove(f.Name()) }
	_, err = fmt.Fprintf(f, page, link)
	if err = errors.Join(err, f.Close()); err != nil {
		remove()
		return func() {}, err
	}
	cmd := exec.Command(command[0], append(command[1:len(command):len(command)], f.Name())...)
	detach(cmd)
	if err := cmd.Start(); err != nil {
		remove()
		return func() {}, err
	}
	go cmd.Wait() // a browser may live longer than this program
	time.AfterFunc(pageLifetime, remove)
	return remove, nil
}

// browserCommand returns the system's own way to open a file.
func browserCommand(system string, getenv func(string) string) ([]string, error) {
	switch system {
	case "windows":
		root := getenv("SystemRoot")
		if !filepath.IsAbs(root) {
			return nil, errors.New("SystemRoot is not set")
		}
		return []string{filepath.Join(root, "System32", "rundll32.exe"), "url.dll,FileProtocolHandler"}, nil
	case "darwin":
		return []string{"/usr/bin/open"}, nil
	}
	if getenv("SSH_CONNECTION") != "" || getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "" {
		return nil, errors.New("no desktop here")
	}
	return []string{"xdg-open"}, nil
}
