package scan_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RehmanaliMomin/secretrail/internal/agents"
	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/RehmanaliMomin/secretrail/internal/fakes"
	"github.com/RehmanaliMomin/secretrail/internal/scan"
)

func det(t testing.TB) *detect.Detector {
	d, err := detect.New(detect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func line(t testing.TB, ts string, text string) string {
	b, err := json.Marshal(map[string]any{"timestamp": ts, "text": text})
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

// TestChunkingAndLongLines writes a JSONL file whose lines straddle the
// reader's chunk boundaries, including one line larger than a chunk, and
// checks every secret is found on the right line.
func TestChunkingAndLongLines(t *testing.T) {
	g := fakes.New(20)
	dir := t.TempDir()
	path := filepath.Join(dir, "big.jsonl")
	var b strings.Builder
	want := map[int]string{} // line -> secret
	filler := strings.Repeat("lorem ipsum dolor sit amet ", 40)
	ln := 1
	for i := 0; i < 30000; i++ {
		text := filler
		if i%5000 == 4999 {
			s := g.GitHubPAT()
			want[ln] = s
			text += " token " + s
		}
		if i == 15000 {
			// ~6 MB single line, larger than the 4 MB chunk size.
			s := g.AWSAccessKeyID()
			want[ln] = s
			text = strings.Repeat("x y ", 1_500_000) + " id " + s
		}
		b.WriteString(line(t, "2026-01-02T03:04:05Z", text))
		ln++
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	targets := agents.PathTargets([]string{path})
	res, err := scan.Run(context.Background(), scan.Config{Detector: det(t), Workers: 3}, targets)
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 30000 {
		t.Errorf("records = %d, want 30000", res.Records)
	}
	got := map[int]bool{}
	for _, f := range res.Findings {
		for _, l := range f.Locations {
			got[l.Line] = true
		}
	}
	for l := range want {
		if !got[l] {
			t.Errorf("secret on line %d not found", l)
		}
	}
	if len(res.Findings) != len(want) {
		t.Errorf("findings = %d, want %d", len(res.Findings), len(want))
	}
}

// TestDedupAcrossFiles checks grouping by fingerprint, occurrence counting,
// first/last seen, and that the result cache does not lose occurrences.
func TestDedupAcrossFiles(t *testing.T) {
	g := fakes.New(21)
	key := g.Anthropic()
	big := strings.Repeat("some long tool output ", 50) + key // > cache threshold
	dir := t.TempDir()
	for i, ts := range []string{"2026-01-01T00:00:00Z", "2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z"} {
		content := line(t, ts, big) + line(t, ts, big)
		if err := os.WriteFile(filepath.Join(dir, "s"+string(rune('a'+i))+".jsonl"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := scan.Run(context.Background(), scan.Config{Detector: det(t), Workers: 2}, agents.PathTargets([]string{dir}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("want 1 grouped finding, got %d", len(res.Findings))
	}
	f := res.Findings[0]
	if f.Count != 6 || f.Sessions != 3 {
		t.Errorf("count=%d sessions=%d, want 6/3", f.Count, f.Sessions)
	}
	if f.FirstSeen.Month() != time.January || f.LastSeen.Month() != time.March {
		t.Errorf("first/last = %v / %v", f.FirstSeen, f.LastSeen)
	}
	if strings.Contains(f.Masked, key) || strings.Contains(f.Locations[0].Context, key) {
		t.Error("raw secret leaked into finding")
	}

	// --since drops older occurrences.
	res, err = scan.Run(context.Background(), scan.Config{Detector: det(t), Since: time.Date(2026, 2, 15, 0, 0, 0, 0, time.UTC)}, agents.PathTargets([]string{dir}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Count != 2 {
		t.Errorf("since filter: %+v", res.Findings)
	}
}

func TestInvalidJSONLinesAreScannedAsText(t *testing.T) {
	g := fakes.New(22)
	key := g.GitHubPAT()
	path := filepath.Join(t.TempDir(), "broken.jsonl")
	if err := os.WriteFile(path, []byte(`{"ok":true}`+"\n"+`{"truncated": "token `+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), scan.Config{Detector: det(t)}, agents.PathTargets([]string{path}))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Locations[0].Line != 2 {
		t.Fatalf("got %+v", res.Findings)
	}
}

func BenchmarkScanTranscript(b *testing.B) {
	g := fakes.New(23)
	dir := b.TempDir()
	path := filepath.Join(dir, "t.jsonl")
	var sb strings.Builder
	prose := "The handler reads the auth token from the request header and passes the API key to the client. "
	for i := 0; i < 20000; i++ {
		// Unique per line so the result cache cannot help.
		text := strconv.Itoa(i) + " " + strings.Repeat(prose, 8)
		if i%1000 == 0 {
			text += g.GitHubPAT()
		}
		sb.WriteString(line(b, "2026-01-02T03:04:05Z", text))
	}
	os.WriteFile(path, []byte(sb.String()), 0o600)
	targets := agents.PathTargets([]string{path})
	d := det(b)
	b.SetBytes(int64(sb.Len()))
	for b.Loop() {
		if _, err := scan.Run(context.Background(), scan.Config{Detector: d}, targets); err != nil {
			b.Fatal(err)
		}
	}
}
