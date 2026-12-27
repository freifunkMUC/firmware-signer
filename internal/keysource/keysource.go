// Package keysource reads the private key for the moment of one signature and forgets it again.
//
// Only the public key is kept. Buffers owned here are overwritten after use, but Go cannot
// guarantee that no copy survives: the runtime may copy stacks, parsers may allocate, the
// kernel keeps pipe and page cache data, and memory can be swapped out. Disabling core dumps
// (see HardenProcess) and encrypted swap narrow this; only an external signer would close it.
package keysource

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/gluonsig"
)

// An ecdsautils secret is 64 hex digits; the slack is for a line ending, anything longer is wrong.
const maxKeyLen = 66

// commandTimeout leaves time to unlock a password manager.
const commandTimeout = 2 * time.Minute

// Source knows where the key is, not what it is.
type Source struct {
	file    string
	command []string

	mu     sync.Mutex
	public *gluonsig.PublicKey
}

// New takes exactly one of a key file or a command printing the key.
func New(file string, command []string) (*Source, error) {
	if (file == "") == (len(command) == 0) {
		return nil, errors.New("configure exactly one of key file and key command")
	}
	return &Source{file: file, command: append([]string(nil), command...)}, nil
}

// Public returns the public key, reading the private key once if it is not yet known.
func (s *Source) Public(ctx context.Context) (gluonsig.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.public != nil {
		return *s.public, nil
	}
	key, err := s.load(ctx)
	if err != nil {
		return gluonsig.PublicKey{}, err
	}
	defer key.Wipe()
	pub := key.Public()
	s.public = &pub
	return pub, nil
}

// Sign reads the key, signs body and wipes the key. It refuses a key other than the one
// Public reported, because the user confirmed the signature of that one.
func (s *Source) Sign(ctx context.Context, body []byte) (gluonsig.Signature, error) {
	var none gluonsig.Signature
	pub, err := s.Public(ctx)
	if err != nil {
		return none, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, err := s.load(ctx)
	if err != nil {
		return none, err
	}
	defer key.Wipe()
	if key.Public() != pub {
		return none, errors.New("the key has changed since the program started, restart it")
	}
	sig, err := key.Sign(body)
	if err != nil {
		return none, errors.New("signing failed")
	}
	if !gluonsig.Verify(pub, body, sig) {
		return none, errors.New("the new signature does not verify, not using it")
	}
	return sig, nil
}

func (s *Source) load(ctx context.Context) (*gluonsig.PrivateKey, error) {
	// One byte more than allowed, to notice input that is too long without growing the buffer.
	var buf [maxKeyLen + 1]byte
	defer clear(buf[:])
	var n int
	var err error
	if s.file != "" {
		n, err = readKeyFile(s.file, buf[:])
	} else {
		n, err = runKeyCommand(ctx, s.command, buf[:])
	}
	if err != nil {
		return nil, err
	}
	if n > maxKeyLen {
		return nil, errors.New("key source returned more than a key: expected 64 hex digits")
	}
	text := buf[:n]
	if n >= 2 && text[n-2] == '\r' && text[n-1] == '\n' {
		text[n-2] = '\n'
		text = text[:n-1]
	}
	key, err := gluonsig.ParsePrivateKey(text)
	if err != nil {
		// The parser's message is dropped on purpose: it could quote the input.
		return nil, errors.New("key source did not return a private key: expected 64 hex digits")
	}
	return key, nil
}

func readFull(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = nil
	}
	return n, err
}

// runKeyCommand uses its own pipe so that no buffer outside buf ever holds the output.
func runKeyCommand(ctx context.Context, argv []string, buf []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	r, w, err := os.Pipe()
	if err != nil {
		return 0, fmt.Errorf("key command: %w", err)
	}
	defer r.Close()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdout = w // stderr stays discarded: it must not reach logs
	err = cmd.Start()
	w.Close()
	if err != nil {
		return 0, fmt.Errorf("start key command: %w", err)
	}
	// A grandchild may keep the pipe open after the command was killed.
	stop := context.AfterFunc(ctx, func() { r.SetReadDeadline(time.Now()) })
	defer stop()
	n, readErr := readFull(r, buf)
	if n == len(buf) || readErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	switch {
	case n == len(buf):
		return n, nil
	case readErr != nil:
		return 0, errors.New("key command did not finish in time")
	case waitErr != nil:
		return 0, fmt.Errorf("key command failed (%w): run it in a terminal to see why", waitErr)
	}
	return n, nil
}
