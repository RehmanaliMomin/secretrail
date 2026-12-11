package detect

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// goSourceCorpus returns real, secret-free text that is dense in the words
// generic rules key on (key, token, auth, secret, password).
func goSourceCorpus(b *testing.B) []byte {
	root, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		b.Skip("go toolchain not available")
	}
	var out []byte
	for _, dir := range []string{"net/http", "crypto/tls", "net/http/httputil"} {
		files, _ := filepath.Glob(filepath.Join(strings.TrimSpace(string(root)), "src", dir, "*.go"))
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err == nil {
				out = append(out, data...)
			}
		}
	}
	if len(out) == 0 {
		b.Skip("GOROOT sources not available")
	}
	return out
}

func BenchmarkDetectGoSource(b *testing.B) {
	d, _ := New(Options{})
	sc := d.NewScratch()
	text := goSourceCorpus(b)
	// Scan in transcript-sized strings.
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		for i := 0; i < len(text); i += 16 << 10 {
			d.Detect(text[i:min(len(text), i+16<<10)], sc)
		}
	}
}
