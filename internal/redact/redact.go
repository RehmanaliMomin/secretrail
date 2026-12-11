// Package redact rewrites transcript files, replacing detected secrets with
// "[REDACTED:<rule>]". It is careful by construction: every file is backed up
// first, rewritten to a temporary file, validated, and only then atomically
// renamed over the original — and only if the original did not change in the
// meantime (e.g. because the agent is still running and appending to it).
package redact

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/valyala/fastjson"

	"github.com/RehmanaliMomin/secretrail/internal/agents"
	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/RehmanaliMomin/secretrail/internal/scan"
)

// Filter selects which matches to redact.
type Filter struct {
	MinSeverity    detect.Severity
	IncludeGeneric bool
	Fingerprints   []string
}

func (f Filter) keep(m detect.Match) bool {
	if m.Rule.Generic() && !f.IncludeGeneric {
		return false
	}
	if m.Rule.Severity < f.MinSeverity {
		return false
	}
	if len(f.Fingerprints) > 0 {
		fp := detect.Fingerprint(m.Secret)
		for _, want := range f.Fingerprints {
			if strings.HasPrefix(fp, want) {
				return true
			}
		}
		return false
	}
	return true
}

// FilePlan is the set of secrets to remove from one file. Secret values are
// held in memory only and never printed.
type FilePlan struct {
	Target  *agents.Target
	secrets map[string]string // raw value -> rule id
	Matches int
	Rules   map[string]int
}

// Secrets returns the number of distinct secrets planned for removal.
func (p *FilePlan) Secrets() int { return len(p.secrets) }

// Supported reports whether the file format can be rewritten safely.
func (p *FilePlan) Supported() bool { return p.Target.Format != agents.FormatSQLite }

// Plan scans targets and returns, per file, the secrets to redact.
func Plan(ctx context.Context, det *detect.Detector, targets []*agents.Target, f Filter, workers int, progress func(done, total int64)) ([]*FilePlan, error) {
	var mu sync.Mutex
	plans := map[string]*FilePlan{}
	cfg := scan.Config{
		Detector: det, Workers: workers, Progress: progress,
		Collect: func(t *agents.Target, m detect.Match) {
			if !f.keep(m) {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			p := plans[t.Path]
			if p == nil {
				p = &FilePlan{Target: t, secrets: map[string]string{}, Rules: map[string]int{}}
				plans[t.Path] = p
			}
			if _, ok := p.secrets[m.Secret]; !ok {
				p.secrets[m.Secret] = m.Rule.ID
				p.Rules[m.Rule.ID]++
			}
			p.Matches++
		},
	}
	if _, err := scan.Run(ctx, cfg, targets); err != nil {
		return nil, err
	}
	out := make([]*FilePlan, 0, len(plans))
	for _, p := range plans {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target.Path < out[j].Target.Path })
	return out, nil
}

// jsEscape escapes s the way JSON.stringify does (without surrounding quotes).
func jsEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// goEscape escapes s as encoding/json does (HTML-safe), without quotes.
func goEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// replacer builds a replacer covering the raw and JSON-escaped spellings of
// each secret, longest first so that overlapping secrets resolve sensibly.
func (p *FilePlan) replacer() (*strings.Replacer, [][]byte) {
	type pair struct{ old, new string }
	var pairs []pair
	seen := map[string]bool{}
	for secret, rule := range p.secrets {
		repl := "[REDACTED:" + rule + "]"
		forms := []string{secret}
		if p.Target.Format != agents.FormatText {
			forms = append(forms, jsEscape(secret), goEscape(secret))
		}
		for _, f := range forms {
			if f != "" && !seen[f] {
				seen[f] = true
				pairs = append(pairs, pair{f, repl})
			}
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return len(pairs[i].old) > len(pairs[j].old) })
	var args []string
	var needles [][]byte
	for _, pr := range pairs {
		args = append(args, pr.old, pr.new)
		needles = append(needles, []byte(pr.old))
	}
	return strings.NewReplacer(args...), needles
}

// Outcome describes what Apply did to one file.
type Outcome struct {
	Path         string
	LinesChanged int
	Backup       string
	Skipped      string // reason, if the file was left untouched
}

// ErrChanged is returned when a file was modified after it was scanned.
var ErrChanged = errors.New("file changed since it was scanned (is the agent still running?)")

// Apply rewrites one file. backupRoot is where the original is copied first.
func Apply(p *FilePlan, backupRoot string) (Outcome, error) {
	t := p.Target
	out := Outcome{Path: t.Path}
	if !p.Supported() {
		out.Skipped = "SQLite databases are not rewritten; delete the conversation in the app instead"
		return out, nil
	}
	fi, err := os.Stat(t.Path)
	if err != nil {
		return out, err
	}
	if fi.Size() != t.Size || !fi.ModTime().Equal(t.ModTime) {
		return out, ErrChanged
	}

	// 1. Back up the original.
	backup := filepath.Join(backupRoot, strings.TrimPrefix(filepath.ToSlash(filepath.Clean(t.Path)), "/"))
	backup = filepath.FromSlash(strings.ReplaceAll(backup, ":", ""))
	if err := os.MkdirAll(filepath.Dir(backup), 0o700); err != nil {
		return out, err
	}
	if err := copyFile(t.Path, backup, 0o600); err != nil {
		return out, fmt.Errorf("backup: %w", err)
	}
	out.Backup = backup

	// 2. Rewrite into a temp file next to the original.
	tmp, err := os.CreateTemp(filepath.Dir(t.Path), "."+filepath.Base(t.Path)+".secretrail-*")
	if err != nil {
		return out, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	changed, err := rewrite(t, p, tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return out, err
	}
	out.LinesChanged = changed
	if changed == 0 {
		out.Skipped = "secret not found verbatim in file (unusual encoding)"
		return out, nil
	}

	// 3. Validate JSON documents as a whole.
	if t.Format == agents.FormatJSON {
		data, err := os.ReadFile(tmpName)
		if err != nil {
			return out, err
		}
		if err := fastjson.ValidateBytes(data); err != nil {
			return out, fmt.Errorf("redacted JSON is invalid, original left untouched: %w", err)
		}
	}

	// 4. Swap it in, unless the original changed meanwhile.
	fi2, err := os.Stat(t.Path)
	if err != nil {
		return out, err
	}
	if fi2.Size() != t.Size || !fi2.ModTime().Equal(t.ModTime) {
		return out, ErrChanged
	}
	if err := os.Chmod(tmpName, fi.Mode().Perm()); err != nil {
		return out, err
	}
	if err := os.Rename(tmpName, t.Path); err != nil {
		return out, err
	}
	return out, nil
}

func rewrite(t *agents.Target, p *FilePlan, w io.Writer) (int, error) {
	in, err := os.Open(t.Path)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	r := bufio.NewReaderSize(in, 1<<20)
	bw := bufio.NewWriterSize(w, 1<<20)
	rep, needles := p.replacer()
	changed := 0
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			hit := false
			for _, n := range needles {
				if bytes.Contains(line, n) {
					hit = true
					break
				}
			}
			if hit {
				nl := rep.Replace(string(line))
				if t.Format == agents.FormatJSONL {
					body := bytes.TrimSpace([]byte(nl))
					if len(body) > 0 && fastjson.ValidateBytes(body) != nil {
						return 0, fmt.Errorf("redaction would corrupt a JSONL record; original left untouched")
					}
				}
				if _, err := bw.WriteString(nl); err != nil {
					return 0, err
				}
				changed++
			} else if _, err := bw.Write(line); err != nil {
				return 0, err
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
	}
	return changed, bw.Flush()
}

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// BackupDir returns a fresh, timestamped backup directory under root.
func BackupDir(root string) string {
	return filepath.Join(root, time.Now().Format("20060102-150405"))
}
