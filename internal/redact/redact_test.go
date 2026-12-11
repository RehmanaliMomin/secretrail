package redact_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/valyala/fastjson"

	"github.com/RehmanaliMomin/secretrail/internal/agents"
	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/RehmanaliMomin/secretrail/internal/fakes"
	"github.com/RehmanaliMomin/secretrail/internal/redact"
)

func plan(t *testing.T, paths []string, f redact.Filter) []*redact.FilePlan {
	t.Helper()
	d, err := detect.New(detect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ps, err := redact.Plan(context.Background(), d, agents.PathTargets(paths), f, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestRedactJSONL(t *testing.T) {
	g := fakes.New(30)
	gh, key := g.GitHubPAT(), g.PrivateKeyPEM()
	dir := t.TempDir()
	path := filepath.Join(dir, "session.jsonl")
	var b bytes.Buffer
	for _, r := range []map[string]any{
		{"type": "user", "text": "token " + gh},
		{"type": "tool", "output": "-- key --\n" + key + "\n-- end --"}, // newlines are JSON-escaped on disk
		{"type": "assistant", "text": "nothing to see"},
	} {
		data, _ := json.Marshal(r)
		b.Write(data)
		b.WriteByte('\n')
	}
	original := b.Bytes()
	if err := os.WriteFile(path, original, 0o640); err != nil {
		t.Fatal(err)
	}

	ps := plan(t, []string{path}, redact.Filter{MinSeverity: detect.Low})
	if len(ps) != 1 || ps[0].Secrets() != 2 {
		t.Fatalf("plan: %+v", ps)
	}
	backups := filepath.Join(dir, "backups")
	out, err := redact.Apply(ps[0], backups)
	if err != nil {
		t.Fatal(err)
	}
	if out.LinesChanged != 2 || out.Skipped != "" {
		t.Fatalf("outcome %+v", out)
	}
	got, _ := os.ReadFile(path)
	if bytes.Contains(got, []byte(gh)) || bytes.Contains(got, []byte("PRIVATE KEY")) {
		t.Fatal("secret still present after redaction")
	}
	if !bytes.Contains(got, []byte("[REDACTED:github-pat]")) || !bytes.Contains(got, []byte("[REDACTED:private-key]")) {
		t.Fatalf("replacement markers missing: %s", got)
	}
	for _, l := range bytes.Split(bytes.TrimSpace(got), []byte("\n")) {
		if err := fastjson.ValidateBytes(l); err != nil {
			t.Fatalf("invalid JSONL after redaction: %v", err)
		}
	}
	if !bytes.Contains(got, []byte("nothing to see")) {
		t.Error("unrelated content changed")
	}
	fi, _ := os.Stat(path)
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640 {
		t.Errorf("mode changed to %v", fi.Mode().Perm())
	}
	bak, err := os.ReadFile(out.Backup)
	if err != nil || !bytes.Equal(bak, original) {
		t.Fatalf("backup missing or different: %v", err)
	}
	bfi, _ := os.Stat(out.Backup)
	if runtime.GOOS != "windows" && bfi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %v, want 0600", bfi.Mode().Perm())
	}
	// Running again finds nothing.
	if ps := plan(t, []string{path}, redact.Filter{MinSeverity: detect.Low}); len(ps) != 0 {
		t.Errorf("second pass still finds %d files", len(ps))
	}
}

func TestRedactRefusesChangedFile(t *testing.T) {
	g := fakes.New(31)
	path := filepath.Join(t.TempDir(), "live.jsonl")
	os.WriteFile(path, []byte(`{"text":"token `+g.GitHubPAT()+`"}`+"\n"), 0o600)
	ps := plan(t, []string{path}, redact.Filter{MinSeverity: detect.Low})
	// Simulate the agent appending to the transcript after the scan.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"text":"new message"}` + "\n")
	f.Close()
	os.Chtimes(path, time.Now().Add(time.Second), time.Now().Add(time.Second))
	if _, err := redact.Apply(ps[0], t.TempDir()); !errors.Is(err, redact.ErrChanged) {
		t.Fatalf("want ErrChanged, got %v", err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "REDACTED") {
		t.Fatal("file was modified")
	}
}

func TestRedactFilter(t *testing.T) {
	g := fakes.New(32)
	tok := g.Random("abcdefghijkmnpqrstuvwxyz0123456789", 32)
	path := filepath.Join(t.TempDir(), "notes.txt")
	os.WriteFile(path, []byte("service_token = \""+tok+"\"\nJWT "+g.JWT()+"\n"), 0o600)
	// Generic matches are excluded unless asked for; severity filter applies.
	if ps := plan(t, []string{path}, redact.Filter{MinSeverity: detect.High}); len(ps) != 0 {
		t.Fatalf("high filter should exclude medium jwt and generic: %d", len(ps))
	}
	ps := plan(t, []string{path}, redact.Filter{MinSeverity: detect.Low})
	if len(ps) != 1 || ps[0].Secrets() != 1 {
		t.Fatalf("default should only include the jwt: %+v", ps)
	}
	ps = plan(t, []string{path}, redact.Filter{MinSeverity: detect.Low, IncludeGeneric: true})
	if len(ps) != 1 || ps[0].Secrets() != 2 {
		t.Fatalf("include-generic should include both")
	}
	fp := detect.Fingerprint(tok)
	ps = plan(t, []string{path}, redact.Filter{MinSeverity: detect.Low, IncludeGeneric: true, Fingerprints: []string{fp[:8]}})
	if len(ps) != 1 || ps[0].Secrets() != 1 || ps[0].Rules["generic-api-key"] != 1 {
		t.Fatalf("fingerprint filter: %+v", ps)
	}
}
