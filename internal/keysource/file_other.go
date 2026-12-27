//go:build !unix

package keysource

import "errors"

// Without Unix owners and modes the file cannot be checked, so it is refused.
func readKeyFile(string, []byte) (int, error) {
	return 0, errors.New("key files are only supported on Unix, use a key command")
}
