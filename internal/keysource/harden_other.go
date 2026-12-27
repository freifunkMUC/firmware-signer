//go:build !unix

package keysource

// HardenProcess has nothing to set on this platform.
func HardenProcess() error { return nil }
