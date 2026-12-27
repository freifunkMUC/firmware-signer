//go:build unix

package localui

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/dest"
)

func TestOnlyLoopback(t *testing.T) {
	d := []dest.Destination{&fakeDest{name: "one"}}
	for listen, ok := range map[string]bool{
		"": true, "127.0.0.1:0": true, "[::1]:8000": true, "localhost:8000": true,
		"0.0.0.0:8000": false, ":8000": false, "[::]:8000": false, "192.0.2.1:8000": false,
		"example.org:80": false, "127.0.0.1": false, "127.0.0.1:x": false,
	} {
		_, err := New(Options{Config: &config.Config{KeyFile: "k", Listen: listen}, Destinations: d})
		if (err == nil) != ok {
			t.Error(listen, err)
		}
	}
	for _, o := range []Options{{}, {Config: &config.Config{KeyFile: "k"}}, {Config: &config.Config{}, Destinations: d}} {
		if _, err := New(o); err == nil {
			t.Error("accepted", o)
		}
	}
}

// Someone else on [::1] with our port would get the requests of a browser that tries IPv6 first.
func TestBothLoopbackAddresses(t *testing.T) {
	var v4Calls int
	fail := func(v6 error) listenFunc {
		return func(network, address string) (net.Listener, error) {
			if network == "tcp6" {
				return nil, &net.OpError{Op: "listen", Err: os.NewSyscallError("bind", v6)}
			}
			v4Calls++
			return net.Listen(network, address)
		}
	}
	if _, _, err := listenLoopback(0, fail(syscall.EADDRINUSE)); !errors.Is(err, syscall.EADDRINUSE) || v4Calls != 10 {
		t.Fatal("started although ::1 is taken", err, v4Calls)
	}
	if _, _, err := listenLoopback(0, fail(syscall.EACCES)); err == nil {
		t.Fatal("ignored an unknown error")
	}
	ls, _, err := listenLoopback(0, fail(syscall.EADDRNOTAVAIL))
	if err != nil || len(ls) != 1 {
		t.Fatal("no IPv6 must work", err)
	}
	ls[0].Close()

	other, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	defer other.Close()
	port := other.Addr().(*net.TCPAddr).Port
	if ls, _, err := listenLoopback(port, net.Listen); err == nil {
		t.Fatal("started on "+strconv.Itoa(port), ls)
	}
}

func stopped(t *testing.T, a *app) {
	t.Helper()
	select {
	case err := <-a.done:
		if err != nil {
			t.Fatal(err)
		}
		a.done <- nil // for the cleanup
	case <-time.After(10 * time.Second):
		t.Fatal("still running")
	}
	if _, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(a.s.auth.port()), time.Second); err == nil {
		t.Fatal("still listening")
	}
}

func TestIdleTimeout(t *testing.T) {
	w := newWorld(t)
	w.idle = 600 * time.Millisecond
	a := w.start()
	// Requests without a session must not keep the program alive.
	start := time.Now()
	for time.Since(start) < 2*time.Second {
		conn, err := net.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(a.s.auth.port()))
		if err != nil {
			break
		}
		conn.Write([]byte("GET / HTTP/1.0\r\nHost: " + a.s.host + "\r\n\r\n"))
		conn.Close()
		time.Sleep(100 * time.Millisecond)
	}
	if time.Since(start) >= 2*time.Second {
		t.Fatal("unauthenticated requests reset the idle timer")
	}
	stopped(t, a)
}

func TestQuit(t *testing.T) {
	a := newWorld(t).start()
	if r := a.post("/quit"); r.status != 200 || a.lastPage().Active != "quit" {
		t.Fatal(r.status, a.lastPage().Active)
	}
	stopped(t, a)
}

func TestCancelAndRunOnce(t *testing.T) {
	a := newWorld(t).start()
	a.cancel()
	stopped(t, a)
	if err := a.s.Run(context.Background()); err == nil {
		t.Fatal("ran twice")
	}
}

func TestRunNeedsUsableKey(t *testing.T) {
	w := newWorld(t)
	s, err := New(Options{Config: &config.Config{KeyFile: w.keyPath}, Destinations: []dest.Destination{w.one}})
	if err != nil {
		t.Fatal(err)
	}
	s.out = &w.out
	if err := os.Chmod(w.keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Run(context.Background()); err == nil || w.out.String() != "" {
		t.Fatal("started with a readable key", err)
	}
}
