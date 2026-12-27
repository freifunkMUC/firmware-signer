package dest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/config"
	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

const (
	maxSSHAnswer = maxManifestSize/3*4 + maxSmallAnswer // a manifest in base64
	maxStderr    = 4 << 10
	waitDelay    = 2 * time.Second
)

// Operations of the stdio protocol: one stdioRequest in, one stdioResponse out.
const (
	opList   = "list"
	opRead   = "read"
	opAppend = "append"
)

type stdioRequest struct {
	Op     string              `json:"op"`
	Path   string              `json:"path,omitempty"`
	Append *wire.AppendRequest `json:"append,omitempty"`
}

type stdioResponse struct {
	Error     string      `json:"error,omitempty"`
	Kind      string      `json:"kind,omitempty"`
	Manifests []wire.Item `json:"manifests,omitempty"`
	Content   []byte      `json:"content,omitempty"` // base64
	Result    string      `json:"result,omitempty"`
	SHA256    string      `json:"sha256,omitempty"`
}

type sshBackend struct {
	program, host, command string
}

func newSSH(c config.Destination) *sshBackend {
	command := c.Command
	if command == "" {
		command = config.DefaultCommand
	}
	return &sshBackend{program: "ssh", host: c.Host, command: command}
}

func (s *sshBackend) args() []string {
	return []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no",
		"--", s.host, s.command,
	}
}

// minimalEnv is never nil, because a nil Env would pass on the whole environment.
func minimalEnv() []string {
	env := []string{"LC_ALL=C"}
	for _, name := range []string{"HOME", "PATH", "USER", "LOGNAME", "SSH_AUTH_SOCK"} {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return env
}

// capped keeps at most limit bytes and calls full once when more arrives.
// The buffer is not embedded: its ReadFrom would let io.Copy bypass the limit.
type capped struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
	full     func()
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.limit - c.buf.Len()
	if len(p) <= room {
		return c.buf.Write(p)
	}
	c.buf.Write(p[:room])
	if !c.overflow && c.full != nil {
		c.full()
	}
	c.overflow = true
	return len(p), nil
}

func (s *sshBackend) call(ctx context.Context, r stdioRequest) (stdioResponse, error) {
	var resp stdioResponse
	input, err := json.Marshal(r)
	if err != nil {
		return resp, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	runCtx, kill := context.WithCancel(ctx)
	defer kill()
	stdout := &capped{limit: maxSSHAnswer, full: kill}
	stderr := &capped{limit: maxStderr}
	cmd := exec.CommandContext(runCtx, s.program, s.args()...)
	cmd.Env = minimalEnv()
	cmd.Stdin = bytes.NewReader(append(input, '\n'))
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = waitDelay
	err = cmd.Run()
	// A lingering connection master may hold the pipes after a successful exit.
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState.Success() {
		err = nil
	}
	if stdout.overflow {
		return resp, fmt.Errorf("answer larger than %d bytes", maxSSHAnswer)
	}
	if ctx.Err() != nil {
		return resp, ctx.Err()
	}
	return answer(stdout.buf.Bytes(), stderr.buf.String(), err)
}

// answer prefers the receiver's own error over the exit status of ssh.
func answer(stdout []byte, stderr string, runErr error) (stdioResponse, error) {
	var resp stdioResponse
	err := decode(stdout, &resp)
	switch {
	case err == nil && resp.Error != "":
		return resp, errors.New(CleanText(resp.Error))
	case runErr != nil:
		return resp, fmt.Errorf("ssh: %w: %s", runErr, CleanText(stderr))
	}
	return resp, err
}

func (s *sshBackend) List(ctx context.Context) ([]wire.Item, error) {
	resp, err := s.call(ctx, stdioRequest{Op: opList})
	return resp.Manifests, err
}

func (s *sshBackend) Read(ctx context.Context, path string) ([]byte, error) {
	resp, err := s.call(ctx, stdioRequest{Op: opRead, Path: path})
	return resp.Content, err
}

func (s *sshBackend) Append(ctx context.Context, r wire.AppendRequest) (wire.AppendResponse, error) {
	resp, err := s.call(ctx, stdioRequest{Op: opAppend, Append: &r})
	return wire.AppendResponse{Result: resp.Result, SHA256: resp.SHA256}, err
}
