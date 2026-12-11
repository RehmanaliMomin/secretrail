package agents

import (
	"os"
	"path/filepath"
	"strings"
)

// CustomID is the agent id used for files passed with --path.
const CustomID = "custom"

// skipNames are lock files and rule files that are full of hashes or
// credential-shaped patterns but never contain secrets (the same idea as
// gitleaks' global path allowlist).
var skipNames = map[string]bool{
	"gitleaks.toml": true, "go.sum": true, "go.work.sum": true,
	"package-lock.json": true, "npm-shrinkwrap.json": true, "yarn.lock": true,
	"pnpm-lock.yaml": true, "Cargo.lock": true, "poetry.lock": true,
	"Pipfile.lock": true, "composer.lock": true, "Gemfile.lock": true,
}

// PathTargets returns targets for user-specified files or directories. JSONL
// and JSON files have every string scanned; other text files are scanned
// line by line. Binary files are skipped.
func PathTargets(paths []string) []*Target {
	var out []*Target
	add := func(p string) {
		if skipNames[filepath.Base(p)] || strings.HasSuffix(p, ".min.js") {
			return
		}
		ext := strings.ToLower(filepath.Ext(p))
		var t *Target
		switch ext {
		case ".jsonl", ".ndjson":
			if t = newTarget(CustomID, p, FormatJSONL); t != nil {
				t.Line = genericLine
			}
		case ".json":
			if t = newTarget(CustomID, p, FormatJSON); t != nil {
				t.Whole = genericJSON(RoleOther)
			}
		case ".vscdb", ".db", ".sqlite":
			return
		default:
			if t = newTarget(CustomID, p, FormatText); t != nil {
				t.Whole = plainText(RoleOther)
			}
		}
		if t != nil {
			t.Header.Project = filepath.Dir(p)
			t.Header.Session = filepath.Base(p)
			out = append(out, t)
		}
	}
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			add(p)
			continue
		}
		_ = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if n := d.Name(); path != p && (n == ".git" || n == "node_modules") {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() {
				add(path)
			}
			return nil
		})
	}
	return out
}
