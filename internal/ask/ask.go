// Package ask asks questions in the terminal.
package ask

import (
	"bufio"
	"context"
	"io"
	"strings"
)

// Asker reads the answers to several questions from one input.
type Asker struct{ in *bufio.Reader }

// New returns an Asker for in.
func New(in io.Reader) *Asker { return &Asker{bufio.NewReader(in)} }

// Yes waits for an answer. Anything but y or yes is a no, so is the end of the input or of ctx.
func (a *Asker) Yes(ctx context.Context) bool {
	answer := make(chan string, 1)
	go func() {
		line, _ := a.in.ReadString('\n')
		answer <- line
	}()
	select {
	case line := <-answer:
		line = strings.ToLower(strings.TrimSpace(line))
		return ctx.Err() == nil && (line == "y" || line == "yes")
	case <-ctx.Done():
		return false
	}
}
