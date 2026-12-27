package receiver

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func openServer(t *testing.T) *httptest.Server {
	s, _ := fixture(t)
	h := Handler(s, Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, srv *httptest.Server, from string) int {
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/manifests", nil)
	req.Header.Set("X-Forwarded-For", from)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// Unfinished bodies from a few addresses must not keep others out.
func TestSlowBodiesTakeNoSlots(t *testing.T) {
	srv := openServer(t)
	addr := strings.TrimPrefix(srv.URL, "http://")
	for ip := 1; ip <= 4; ip++ {
		for range 8 {
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			fmt.Fprintf(c, "POST /v1/signatures HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 198.51.100.%d\r\n"+
				"Content-Type: application/json\r\nContent-Length: 300\r\n\r\n{", ip)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if code := get(t, srv, "203.0.113.9"); code != http.StatusOK {
		t.Fatalf("uninvolved caller got %d while 32 slow bodies from 4 addresses are open", code)
	}
}
