package receiver

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/freifunkMUC/firmware-signer/internal/wire"
)

func TestServeStdio(t *testing.T) {
	s, _ := fixture(t)
	var logs bytes.Buffer
	s.SetAuditLogger(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Setenv("SSH_CONNECTION", "192.0.2.7 1 192.0.2.8 22")
	t.Setenv("SSH_ORIGINAL_COMMAND", "rm -rf /")
	ask := func(in string) string {
		var out bytes.Buffer
		if err := ServeStdio(ctx, s, strings.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	r := request(t, 1)
	appendReq := `{"op":"append","append":{"path":"` + r.Path + `","body_sha256":"` + r.BodySHA256 + `","signature":"` + r.Signature + `"}}`
	if got := ask(appendReq); !strings.Contains(got, `"result":"appended"`) {
		t.Error(got)
	}
	if !strings.Contains(logs.String(), "signer=alice result=appended client=192.0.2.7") {
		t.Error(logs.String())
	}
	var list wire.List
	if err := json.Unmarshal([]byte(ask(`{"op":"list"}`)), &list); err != nil || len(list.Manifests) != 1 {
		t.Error(list, err)
	}
	var file stdioContent
	if err := json.Unmarshal([]byte(ask(`{"op":"read","path":"`+testPath+`"}`)), &file); err != nil || !strings.HasPrefix(string(file.Content), "BRANCH=") {
		t.Error(err)
	}
	for in, want := range map[string]string{
		"": "invalid", "x": "invalid", `{"op":"delete"}`: "invalid", `{"op":"append"}`: "invalid",
		`{"op":"list","path":"x"}`: "invalid", `{"op":"list","append":{}}`: "invalid", `{"op":"read","append":{}}`: "invalid",
		`{"op":"list","more":1}`: "invalid", `{"op":"list"}{"op":"list"}`: "invalid",
		strings.Replace(appendReq, `"op":"append",`, `"op":"append","path":"x",`, 1): "invalid",
		strings.Replace(appendReq, `"append":{`, `"append":{"more":1,`, 1):           "invalid",
		`{"op":"list","path":"` + strings.Repeat("a", maxBody) + `"}`:                "invalid",
		`{"op":"read","path":"../x"}`:                                                "invalid", `{"op":"read","path":"v9/sysupgrade/a.manifest"}`: "not_found",
		strings.Replace(appendReq, r.Signature, sign(t, 9, "stable"), 1):     "forbidden",
		strings.Replace(appendReq, r.BodySHA256, strings.Repeat("0", 64), 1): "conflict",
	} {
		got := ask(in)
		var e stdioError
		if err := json.Unmarshal([]byte(got), &e); err != nil || e.Kind != want || e.Error == "" {
			t.Errorf("%.60q: %s", in, got)
		}
	}
}

func TestServeStdioInternal(t *testing.T) {
	s, root := fixture(t)
	s.root = root + "/gone"
	var out bytes.Buffer
	if err := ServeStdio(ctx, s, strings.NewReader(`{"op":"list"}`), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != `{"error":"internal error","kind":"internal"}`+"\n" {
		t.Fatal(got)
	}
}

func TestServeStdioSilentCaller(t *testing.T) {
	s, _ := fixture(t)
	defer func(d time.Duration) { stdinTimeout = d }(stdinTimeout)
	stdinTimeout = 20 * time.Millisecond
	in, w := io.Pipe()
	defer w.Close()
	var out bytes.Buffer
	if err := ServeStdio(ctx, s, in, &out); err != nil || !strings.Contains(out.String(), "invalid request") {
		t.Fatal(out.String(), err)
	}
}
