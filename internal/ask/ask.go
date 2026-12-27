// Package ask asks questions in the terminal.
package ask

import (
	"bufio"
	"context"
	"io"
	"slices"
	"strings"
)

// Asker reads the answers to several questions from one input.
type Asker struct{ in *bufio.Reader }

// New returns an Asker for in.
func New(in io.Reader) *Asker { return &Asker{bufio.NewReader(in)} }

// Yes waits for an answer. Anything but y or yes is a no, so is the end of the input or of ctx.
func (a *Asker) Yes(ctx context.Context) bool { return a.Typed(ctx, "y", "yes") }

// Typed waits for an answer and says whether it is one of words, in any case.
func (a *Asker) Typed(ctx context.Context, words ...string) bool {
	answer := make(chan string, 1)
	go func() {
		line, _ := a.in.ReadString('\n')
		answer <- line
	}()
	select {
	case line := <-answer:
		line = strings.ToLower(strings.TrimSpace(line))
		return ctx.Err() == nil && slices.Contains(words, line)
	case <-ctx.Done():
		return false
	}
}
