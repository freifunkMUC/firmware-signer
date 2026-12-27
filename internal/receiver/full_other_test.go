//go:build !unix

package receiver

import (
	"os"
	"testing"
)

func failsWhenFull(*testing.T, func() error) bool { panic("not on this system") }

// makeFIFO makes a directory: another thing that is not a file.
func makeFIFO(path string, mode uint32) error { return os.Mkdir(path, os.FileMode(mode)) }
