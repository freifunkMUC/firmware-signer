package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestHelperArgs is the program that the tests below start, not a test of its own.
func TestHelperArgs(t *testing.T) {
	out := os.Getenv("HELPER_OUT")
	if out == "" {
		t.Skip("helper")
	}
	data, _ := json.Marshal(flag.Args())
	if err := errors.Join(os.WriteFile(out+".new", data, 0o600), os.Rename(out+".new", out)); err != nil {
		t.Fatal(err)
	}
}

func helperCommand(t *testing.T, args ...string) ([]string, func() []string) {
	out := filepath.Join(t.TempDir(), "args")
	t.Setenv("HELPER_OUT", out)
	return append([]string{os.Args[0], "-test.run=^TestHelperArgs$", "--"}, args...), func() (got []string) {
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			if data, err := os.ReadFile(out); err == nil {
				if err := json.Unmarshal(data, &got); err != nil {
					t.Fatal(err)
				}
				return got
			}
		}
		t.Fatal("the program was not started")
		return nil
	}
}

func TestBrowserSeesOnlyAFileName(t *testing.T) {
	home := t.TempDir()
	for _, name := range []string{"HOME", "TMPDIR", "LocalAppData"} {
		t.Setenv(name, home)
	}
	command, args := helperCommand(t)
	link := "http://fw-0a.localhost:1/?token=ff"
	remove, err := openWith(command, link)
	if err != nil {
		t.Fatal(err)
	}
	file := args()[0]
	st, err := os.Stat(file)
	if err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	if text, _ := os.ReadFile(file); !strings.Contains(string(text), `content="0;url=`+link+`"`) || strings.Contains(file, "token") {
		t.Errorf("%s: %s", file, text)
	}
	remove()
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Error("the file is still there")
	}
	if _, err := openWith([]string{filepath.Join(home, "missing")}, link); err == nil {
		t.Error("no error")
	}
	if left, _ := filepath.Glob(filepath.Join(home, "*.html")); left != nil {
		t.Errorf("left behind: %q", left)
	}
}

// With BROWSER_SMOKE set, the real browser of this system has to find the page.
func TestRealBrowser(t *testing.T) {
	if os.Getenv("BROWSER_SMOKE") == "" {
		t.Skip("opens a browser")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 9)
	go http.Serve(l, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen <- r.Host + r.RequestURI }))
	want := fmt.Sprintf("fw-0123456789abcdef.localhost:%d/?token=ff", l.Addr().(*net.TCPAddr).Port)
	remove, err := openBrowser("http://" + want)
	defer remove()
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-seen:
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	case <-time.After(45 * time.Second):
		t.Error("the browser did not ask for the page")
		addrs, err := net.LookupHost("fw-0123456789abcdef.localhost")
		t.Logf("the system resolves the name to %q, %v", addrs, err)
		remove, err := openBrowser("http://" + l.Addr().String() + "/plain")
		defer remove()
		select {
		case got := <-seen:
			t.Logf("without the name it works: %q %v", got, err)
		case <-time.After(45 * time.Second):
			t.Log("it does not work without the name either")
		}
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
func TestLauncherStarts(t *testing.T) {
	want := []string{"it's", "$HOME", "`id`", "%u", "100%", "%PATH%", "a&b", "a^b", "!x!", "ä b", `C:\a b`, `C:\a\`}
	if runtime.GOOS != "windows" {
		want = append(want, `"q"`, "")
	}
	command, args := helperCommand(t, want...)
	home := t.TempDir()
	vars := map[string]string{"AppData": home}
	files, err := launcherFiles(runtime.GOOS, home, func(k string) string { return vars[k] }, command)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		for range 2 { // its own files may be replaced
			if err := errors.Join(f.check(), f.write()); err != nil {
				t.Fatal(err)
			}
		}
	}
	if out, err := exec.Command(files[0].path).CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
	if got := args(); !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestLauncherWaitsAfterAnError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	failing := exec.Command("/bin/sh", "-c", shell([]string{"/bin/sh", "-c", "exit 3"}))
	failing.Stdin = strings.NewReader("\n")
	if out, err := failing.Output(); failing.ProcessState.ExitCode() != 3 || !strings.Contains(string(out), "Press Enter") {
		t.Errorf("%q %v", out, err)
	}
	files, err := launcherFiles("linux", "/home/a", func(string) string { return "" }, []string{"/x"})
	if err != nil || !strings.Contains(files[1].text, "\nTerminal=true\n") {
		t.Error("the code would not be visible", err)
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
		"directory":                     {home},
		"control character":             {os.Args[0], "a\nb"},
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
	if code, text := start(os.Args[0]); runtime.GOOS == "linux" && (code != exitError || !strings.Contains(text, "nothing was changed")) {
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
