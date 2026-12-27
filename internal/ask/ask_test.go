package ask

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestYes(t *testing.T) {
	a := New(strings.NewReader("y\nn\n YES \nyep\n\ny"))
	for i, want := range []bool{true, false, true, false, false, true, false} {
		if got := a.Yes(t.Context()); got != want {
			t.Errorf("answer %d: %v", i, got)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r, _ := io.Pipe(); New(r).Yes(ctx) || New(strings.NewReader("y\n")).Yes(ctx) {
		t.Error("yes after the end")
	}
}
