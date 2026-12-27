package keysource

import (
	"os/exec"
	"testing"
)

func TestOthersMayNotReadTheKey(t *testing.T) {
	key := testKey(t)
	for name, grant := range map[string]string{"everyone": "*S-1-1-0:R", "users": "*S-1-5-32-545:R", "guests write": "*S-1-5-32-546:W"} {
		path := writeKey(t, key, 0o600)
		if out, err := exec.Command("icacls", path, "/grant", grant).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		t.Log(name)
		refused(t, fileSource(t, path), "accessible to others", key)
	}
	refused(t, fileSource(t, t.TempDir()), "key file", "")
}
