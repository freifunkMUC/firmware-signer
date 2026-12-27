//go:build !unix && !windows

package keysource

import "errors"

// Without a way to see who may read it the file cannot be checked, so it is refused.
func readKeyFile(string, []byte) (int, error) {
	return 0, errors.New("key files are not supported on this system, use a key command")
}
