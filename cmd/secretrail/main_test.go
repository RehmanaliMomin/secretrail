package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RehmanaliMomin/secretrail/internal/fakes"
)

type fixture struct {
	home    string
	secrets []string
	file    string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	for _, k := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME", "OPENCLAW_STATE_DIR", "XDG_CONFIG_HOME", "NO_COLOR"} {
		t.Setenv(k, "")
	}
	g := fakes.New(40)
	home := t.TempDir()
	secrets := []string{g.Anthropic(), g.AWSAccessKeyID(), g.PrivateKeyPEM(), g.JWT()}
	dir := filepath.Join(home, ".claude", "projects", "-proj")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for i, s := range secrets {
		rec := map[string]any{"type": "user", "cwd": "/proj", "sessionId": "s1", "timestamp": "2026-01-0" + string(rune('1'+i)) + "T00:00:00Z",
			"message": map[string]any{"role": "user", "content": "here: " + s + " thanks"}}
		data, _ := json.Marshal(rec)
		b.Write(data)
		b.WriteByte('\n')
	}
	file := filepath.Join(dir, "s1.jsonl")
	if err := os.WriteFile(file, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return fixture{home, secrets, file}
}

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func (f fixture) assertMasked(t *testing.T, name, output string) {
	t.Helper()
	for _, s := range f.secrets {
		if strings.Contains(output, s) {
			t.Fatalf("%s output contains a raw secret", name)
		}
		// Also guard against long substrings of a secret leaking.
		if len(s) > 24 {
			mid := s[len(s)/2-6 : len(s)/2+6]
			if strings.Contains(output, mid) {
				t.Fatalf("%s output contains part of a secret", name)
			}
		}
	}
}

func TestScanOutputsNeverContainSecrets(t *testing.T) {
	f := newFixture(t)
	code, text, _ := runCLI(t, "scan", "--home", f.home, "--no-color")
	if code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	f.assertMasked(t, "text", text)
	for _, want := range []string{"anthropic-api-key", "aws-access-token", "private-key", "jwt", "sk-ant-api03-…", "4 unique secrets across 1 session", "console.anthropic.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("text report missing %q", want)
		}
	}

	code, js, _ := runCLI(t, "scan", "--home", f.home, "--json")
	if code != 1 {
		t.Fatalf("json exit %d", code)
	}
	f.assertMasked(t, "json", js)
	var rep struct {
		Summary struct {
			UniqueSecrets int `json:"unique_secrets"`
		} `json:"summary"`
		Findings []struct {
			Rule        string `json:"rule"`
			Remediation struct{ Advice string }
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(js), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Summary.UniqueSecrets != 4 || len(rep.Findings) != 4 || rep.Findings[0].Remediation.Advice == "" {
		t.Errorf("json summary: %+v", rep)
	}

	_, sarif, _ := runCLI(t, "scan", "--home", f.home, "--sarif")
	f.assertMasked(t, "sarif", sarif)
	if !strings.Contains(sarif, `"version": "2.1.0"`) || !strings.Contains(sarif, "partialFingerprints") {
		t.Error("sarif structure")
	}

	htmlPath := filepath.Join(t.TempDir(), "r.html")
	if code, _, _ := runCLI(t, "scan", "--home", f.home, "--quiet", "--html", htmlPath, "--output", filepath.Join(t.TempDir(), "o.txt")); code != 1 {
		t.Fatalf("html exit %d", code)
	}
	html, _ := os.ReadFile(htmlPath)
	f.assertMasked(t, "html", string(html))
	if !strings.Contains(string(html), "anthropic-api-key") || !strings.Contains(string(html), "<!DOCTYPE html>") {
		t.Error("html content")
	}
}

func TestFailOn(t *testing.T) {
	f := newFixture(t)
	if code, _, _ := runCLI(t, "scan", "--home", f.home, "--fail-on", "none"); code != 0 {
		t.Errorf("--fail-on none: exit %d", code)
	}
	if code, _, _ := runCLI(t, "scan", "--home", f.home, "--fail-on", "critical"); code != 1 {
		t.Errorf("--fail-on critical with critical findings: exit %d", code)
	}
	if code, _, _ := runCLI(t, "scan", "--home", f.home, "--fail-on", "critical", "--rule", "jwt"); code != 0 {
		t.Errorf("--fail-on critical with only medium jwt: exit %d", code)
	}
	if code, _, _ := runCLI(t, "scan", "--home", t.TempDir()); code != 0 {
		t.Errorf("empty home: exit %d", code)
	}
	if code, _, _ := runCLI(t, "scan", "--home", f.home, "--fail-on", "bogus"); code != 2 {
		t.Errorf("bad flag: exit %d", code)
	}
}

func TestRedactDryRunThenApply(t *testing.T) {
	f := newFixture(t)
	before, _ := os.ReadFile(f.file)
	code, out, _ := runCLI(t, "redact", "--home", f.home)
	if code != 0 || !strings.Contains(out, "Dry run") {
		t.Fatalf("dry run: %d %s", code, out)
	}
	f.assertMasked(t, "redact dry-run", out)
	after, _ := os.ReadFile(f.file)
	if !bytes.Equal(before, after) {
		t.Fatal("dry run modified the file")
	}
	backups := filepath.Join(t.TempDir(), "bk")
	code, out, errOut := runCLI(t, "redact", "--home", f.home, "--apply", "--backup-dir", backups)
	if code != 0 {
		t.Fatalf("apply: %d %s %s", code, out, errOut)
	}
	f.assertMasked(t, "redact apply", out)
	after, _ = os.ReadFile(f.file)
	for _, s := range f.secrets {
		if bytes.Contains(after, []byte(s)) {
			t.Fatal("secret survived redaction")
		}
	}
	if code, _, _ := runCLI(t, "scan", "--home", f.home); code != 0 {
		t.Errorf("scan after redact: exit %d", code)
	}
}

func TestMiscCommands(t *testing.T) {
	if code, out, _ := runCLI(t, "rules"); code != 0 || !strings.Contains(out, "anthropic-api-key") {
		t.Errorf("rules: %d", code)
	}
	if code, out, _ := runCLI(t, "agents", "--home", t.TempDir()); code != 0 || !strings.Contains(out, "claude-code") {
		t.Errorf("agents: %d", code)
	}
	if code, out, _ := runCLI(t, "version"); code != 0 || !strings.Contains(out, "secretrail") {
		t.Errorf("version: %d", code)
	}
	if code, _, _ := runCLI(t, "nope"); code != 2 {
		t.Errorf("unknown command: %d", code)
	}
}
