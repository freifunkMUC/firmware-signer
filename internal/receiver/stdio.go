package receiver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

var stdinTimeout = 30 * time.Second

// stdioRequest is the one object read from stdin.
type stdioRequest struct {
	Op     string              `json:"op"` // list, read or append
	Path   string              `json:"path,omitempty"`
	Append *wire.AppendRequest `json:"append,omitempty"`
}

// stdioContent answers "read"; the bytes are base64 in JSON.
type stdioContent struct {
	Content []byte `json:"content"`
}

// stdioError is wire.Error plus a kind, as there is no status code on this transport.
type stdioError struct {
	Error string `json:"error"`
	Kind  string `json:"kind"`
}

var stdioKinds = map[int]string{400: "invalid", 403: "forbidden", 404: "not_found", 409: "conflict", 500: "internal"}

// ServeStdio answers one request, for use as an SSH forced command; the command the
// client asked for is deliberately never looked at. A refusal is an answer, not an error.
func ServeStdio(ctx context.Context, s *Store, in io.Reader, out io.Writer) error {
	answer, err := s.serveOne(ctx, in)
	if err != nil {
		code, text := classify(err)
		if code == 500 {
			s.log().Error("request failed", "error", err.Error())
		}
		answer = stdioError{Error: text, Kind: stdioKinds[code]}
	}
	if err := json.NewEncoder(out).Encode(answer); err != nil {
		return fmt.Errorf("write answer: %w", err)
	}
	return nil
}

func readRequest(ctx context.Context, in io.Reader) (stdioRequest, error) {
	ctx, cancel := context.WithTimeout(ctx, stdinTimeout)
	defer cancel()
	var req stdioRequest
	done := make(chan error, 1)
	go func() {
		// The limit makes an oversized request end as malformed JSON.
		done <- decodeStrict(io.LimitReader(in, maxBody), &req)
	}()
	select {
	case err := <-done:
		return req, err
	case <-ctx.Done():
		return stdioRequest{}, fmt.Errorf("%w: no request in time", ErrInvalid)
	}
}

func (s *Store) serveOne(ctx context.Context, in io.Reader) (any, error) {
	req, err := readRequest(ctx, in)
	if err != nil {
		return nil, err
	}
	switch {
	case req.Op == "list" && req.Path == "" && req.Append == nil:
		items, err := s.List(ctx)
		return wire.List{Manifests: items}, err
	case req.Op == "read" && req.Append == nil:
		data, err := s.Read(ctx, req.Path)
		return stdioContent{Content: data}, err
	case req.Op == "append" && req.Path == "" && req.Append != nil:
		return s.appendStdio(ctx, *req.Append)
	}
	return nil, errors.Join(ErrInvalid, errors.New("unknown operation or field"))
}

func (s *Store) appendStdio(ctx context.Context, r wire.AppendRequest) (wire.AppendResponse, error) {
	resp, signer, err := s.append(ctx, r)
	client, _, _ := strings.Cut(os.Getenv("SSH_CONNECTION"), " ")
	audit(s.log(), r.Path, signer, resp.Result, client, err)
	return resp, err
}

// log discards by default: with SSH the standard error of this process belongs to the caller.
func (s *Store) log() *slog.Logger {
	if s.audit == nil {
		return slog.New(slog.DiscardHandler)
	}
	return s.audit
}

// SetAuditLogger says where ServeStdio logs; call it before serving.
func (s *Store) SetAuditLogger(l *slog.Logger) { s.audit = l }
