//go:build unix

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestBrowserSeesOnlyAFileName(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", home)
	args, link := filepath.Join(home, "args"), "http://fw-0a.localhost:1/?token=ff"
	remove, err := openWith([]string{"/bin/sh", "-c", `printf '%s' "$1" > "$0.new"; mv "$0.new" "$0"`, args}, link)
	if err != nil {
		t.Fatal(err)
	}
	var file string
	for end := time.Now().Add(10 * time.Second); file == ""; time.Sleep(5 * time.Millisecond) {
		data, _ := os.ReadFile(args)
		if file = string(data); time.Now().After(end) {
			t.Fatal("the browser was not started")
		}
	}
	st, err := os.Stat(file)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	if text, _ := os.ReadFile(file); !strings.Contains(string(text), `content="0;url=`+link+`"`) || strings.Contains(file, "token") {
		t.Errorf("%s: %s", file, text)
	}
	remove()
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("the file is still there")
	}
	if _, err := openWith([]string{"/nonexistent"}, link); err == nil {
		t.Error("no error")
	}
	if left, _ := filepath.Glob(filepath.Join(home, "*.html")); left != nil {
		t.Errorf("left behind: %q", left)
	}
}

func TestBrowserCommand(t *testing.T) {
	for _, tc := range []struct {
		system string
		vars   map[string]string
		want   string
	}{
		{"linux", map[string]string{"DISPLAY": ":0"}, "xdg-open"},
		{"linux", map[string]string{"WAYLAND_DISPLAY": "w"}, "xdg-open"},
		{"linux", map[string]string{"DISPLAY": "localhost:10", "SSH_CONNECTION": "x"}, ""},
		{"linux", nil, ""},
		{"darwin", nil, "/usr/bin/open"},
		{"windows", nil, ""},
	} {
		got, err := browserCommand(tc.system, func(k string) string { return tc.vars[k] })
		if strings.Join(got, " ") != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%+v: %q %v", tc, got, err)
		}
	}
}

// The starter must pass every argument unchanged, whatever is in it.
func TestLauncherScript(t *testing.T) {
	want := []string{"it's", `"q"`, "$HOME", "`id`", `a\b`, "%u", "ä b", ""}
	home := t.TempDir()
	files, err := launcherFiles("linux", home, func(string) string { return "" }, append([]string{"/usr/bin/printf", "[%s]"}, want...))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		for range 2 { // its own files may be replaced
			if err := f.check(); err != nil {
				t.Fatal(err)
			}
			if err := f.write(); err != nil {
				t.Fatal(err)
			}
		}
	}
	out, err := exec.Command(files[0].path).Output()
	if err != nil || string(out) != "["+strings.Join(want, "][")+"]" {
		t.Fatalf("%q %v", out, err)
	}
	failing := exec.Command("/bin/sh", "-c", shell([]string{"/bin/false"}))
	failing.Stdin = strings.NewReader("\n")
	if out, err := failing.Output(); err == nil || !strings.Contains(string(out), "Press Enter") {
		t.Errorf("%q %v", out, err)
	}
	if !strings.Contains(files[1].text, "\nTerminal=true\n") {
		t.Error("the code would not be visible")
	}
}

func TestLauncherRefusals(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	start := func(args ...string) (int, string) {
		e, _, errOut := testEnv(map[string]string{"XDG_DATA_HOME": filepath.Join(home, "data")})
		return run(t.Context(), e, append([]string{"launcher"}, args...)), errOut.String()
	}
	for name, args := range map[string][]string{
		"copy in a temporary directory": nil, // the test binary is one
		"relative":                      {"sh"},
		"missing":                       {"/nonexistent"},
		"directory":                     {"/"},
		"control character":             {"/bin/sh", "a\nb"},
	} {
		if code, _ := start(args...); code != exitError {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "data")); !os.IsNotExist(err) {
		t.Error("something was written")
	}
	foreign := filepath.Join(home, "data", "applications", "firmware-signer.desktop")
	os.MkdirAll(filepath.Dir(foreign), 0o700)
	os.WriteFile(foreign, []byte("mine"), 0o600)
	if code, text := start("/bin/sh"); runtime.GOOS == "linux" && (code != exitError || !strings.Contains(text, "nothing was changed")) {
		t.Errorf("exit %d: %s", code, text)
	}
	if data, _ := os.ReadFile(foreign); string(data) != "mine" {
		t.Error("a foreign file was replaced")
	}
}

func TestWindowsLauncher(t *testing.T) {
	text, err := batch([]string{`C:\a b\100%.exe`, "ui"})
	if err != nil || !strings.Contains(text, "\r\n\"C:\\a b\\100%%.exe\" \"ui\"\r\n") {
		t.Errorf("%q %v", text, err)
	}
	if _, err := batch([]string{`a"&calc`}); err == nil {
		t.Error("accepted a quote")
	}
}

func TestDesktopQuote(t *testing.T) {
	if got := desktopQuote("/a b/$c`%\\"); got != `"/a b/\\$c\\`+"`"+`%%\\\\"` {
		t.Error(got)
	}
}
