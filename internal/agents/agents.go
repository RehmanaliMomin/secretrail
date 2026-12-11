// Package agents knows where coding agents keep their transcripts and how to
// turn those files into plain-text documents for secret detection.
//
// Each supported agent lives in its own file and registers itself with
// Register in an init function. Adding an agent means implementing Agent.
package agents

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/valyala/fastjson"
)

// Role says where in a conversation a piece of text came from.
type Role string

const (
	RoleUser       Role = "user_prompt" // typed or pasted by the human
	RoleAssistant  Role = "assistant"   // model output, including reasoning
	RoleToolInput  Role = "tool_input"  // arguments the agent passed to a tool (commands, file writes)
	RoleToolOutput Role = "tool_output" // command output, API responses, search results
	RoleFileRead   Role = "file_read"   // file contents the agent read into context
	RoleSystem     Role = "system"      // instructions, attachments, injected context
	RoleAPIRequest Role = "api_request" // raw request payload logged by the agent
	RoleConfig     Role = "config"      // agent settings / permission rules
	RoleOther      Role = "other"
)

// Doc is one string of text to scan, plus where it came from.
type Doc struct {
	// Text is only valid for the duration of the Emit call.
	Text    []byte
	Role    Role
	Project string
	Session string
	Time    time.Time
	// Line is the 1-based line number for line-oriented files. The scanner
	// fills it in for JSONL targets; whole-file readers may set it.
	Line int
	// RawLines is set when Text is verbatim file content starting at Line,
	// so the exact line of a match can be derived from its offset.
	RawLines bool
}

// Emit receives documents. It must not retain d or d.Text.
type Emit func(d *Doc)

// Header carries per-file defaults, typically read from the first record.
type Header struct {
	Project string
	Session string
}

// Format describes the on-disk representation of a target, which decides
// how `secretrail redact` may rewrite it.
type Format string

const (
	FormatJSONL  Format = "jsonl"
	FormatJSON   Format = "json"
	FormatText   Format = "text"
	FormatSQLite Format = "sqlite"
)

// LineFunc turns one parsed JSONL record into documents.
type LineFunc func(v *fastjson.Value, h *Header, emit Emit)

// WholeFunc reads an entire file and emits documents.
type WholeFunc func(path string, h *Header, emit Emit) error

// Target is a single file to scan.
type Target struct {
	Agent   string
	Path    string
	Size    int64
	ModTime time.Time
	Format  Format
	Header  Header
	// Exactly one of Line or Whole is set.
	Line  LineFunc
	Whole WholeFunc
}

// Env is the environment agents discover files in.
type Env struct {
	Home string
	// Warn reports a non-fatal problem (unreadable file, unknown format).
	Warn func(format string, args ...any)
}

// Agent discovers the transcript files of one coding agent.
type Agent interface {
	ID() string
	Name() string
	// Locations lists the root paths the agent reads (for `secretrail agents`).
	Locations(env *Env) []string
	Discover(env *Env) ([]*Target, error)
}

var registry []Agent

// Register adds an agent. Call it from an init function.
func Register(a Agent) { registry = append(registry, a) }

// All returns registered agents in a stable order.
func All() []Agent {
	out := slices.Clone(registry)
	sort.SliceStable(out, func(i, j int) bool { return order(out[i].ID()) < order(out[j].ID()) })
	return out
}

// ByID returns the registered agent with the given id.
func ByID(id string) Agent {
	for _, a := range registry {
		if a.ID() == id {
			return a
		}
	}
	return nil
}

// DisplayName returns the human-readable name for an agent id.
func DisplayName(id string) string {
	if a := ByID(id); a != nil {
		return a.Name()
	}
	return id
}

func order(id string) int {
	ids := []string{"claude-code", "codex", "cursor", "gemini-cli", "openclaw", "custom"}
	if i := slices.Index(ids, id); i >= 0 {
		return i
	}
	return len(ids)
}

// newTarget stats path and returns a target, or nil if it is not a regular,
// non-empty file.
func newTarget(agent, path string, f Format) *Target {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return nil
	}
	return &Target{Agent: agent, Path: path, Size: fi.Size(), ModTime: fi.ModTime(), Format: f}
}

// walkFiles calls fn for every regular file under root whose name matches.
// Missing roots are silently ignored. Symlinked directories are not followed.
func walkFiles(root string, match func(path string, d os.DirEntry) bool, fn func(path string)) {
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type().IsRegular() && match(path, d) {
			fn(path)
		}
		return nil
	})
}
