//go:build linux

package keysource

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

var chunk = make([]byte, 1<<20)

// inv holds needle^0xFF so that the needle itself is not in this test's memory.
func scan(t *testing.T, inv []byte) int {
	maps, err := os.Open("/proc/self/maps")
	if err != nil {
		t.Skip(err)
	}
	defer maps.Close()
	mem, err := os.Open("/proc/self/mem")
	if err != nil {
		t.Skip(err)
	}
	defer mem.Close()
	hits := 0
	sc := bufio.NewScanner(maps)
	for sc.Scan() {
		var lo, hi uint64
		var perm string
		if n, _ := fmt.Sscanf(sc.Text(), "%x-%x %s", &lo, &hi, &perm); n != 3 || perm[:2] != "rw" || hi-lo > 1<<30 {
			continue
		}
		// One reused, cleared chunk: copies made by the scan itself must not count.
		for off := lo; off < hi; off += uint64(len(chunk)) - 64 {
			clear(chunk)
			n, _ := mem.ReadAt(chunk, int64(off))
			buf := chunk[:n]
		next:
			for i := 0; i+len(inv) <= len(buf); i++ {
				for j, b := range inv {
					if buf[i+j]^0xFF != b {
						continue next
					}
				}
				hits++
			}
		}
	}
	clear(chunk)
	return hits
}

// After Sign has returned, nothing equivalent to the key may be left in memory.
func TestNoKeyResidueAfterSign(t *testing.T) {
	raw := make([]byte, 32)
	rand.Read(raw)
	raw[31] &= 0x0f
	file := filepath.Join(t.TempDir(), "key")
	text := make([]byte, 65)
	hex.Encode(text, raw)
	text[64] = '\n'
	if err := os.WriteFile(file, text, 0o600); err != nil {
		t.Fatal(err)
	}
	needles := map[string][]byte{"raw key": make([]byte, 32), "hmac ipad (key^0x36)": make([]byte, 48), "hmac opad (key^0x5c)": make([]byte, 48), "hex text": nil}
	for i := range 48 {
		k := byte(0)
		if i < 32 {
			k = raw[i]
			needles["raw key"][i] = k ^ 0xFF
		}
		needles["hmac ipad (key^0x36)"][i] = k ^ 0x36 ^ 0xFF
		needles["hmac opad (key^0x5c)"][i] = k ^ 0x5c ^ 0xFF
	}
	for _, c := range text[:64] {
		needles["hex text"] = append(needles["hex text"], c^0xFF)
	}
	clear(raw)
	clear(text)
	s, err := New(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(context.Background(), []byte("body")); err != nil {
		t.Fatal(err)
	}
	for _, gc := range []bool{false, true} {
		if gc {
			runtime.GC()
			runtime.GC()
		}
		for name, inv := range needles {
			if n := scan(t, inv); n > 0 {
				t.Errorf("after GC=%v: %s found %d time(s) in process memory", gc, name, n)
			}
		}
	}
}
