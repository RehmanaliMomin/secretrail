package agents

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/valyala/fastjson"
)

func init() { Register(claude{}) }

// claude reads Claude Code transcripts:
//
//	~/.claude/projects/<project>/<session>.jsonl            (and subagents/*.jsonl)
//	~/.claude/projects/<project>/<session>/tool-results/*   (spilled tool output)
//	~/.claude/projects/<project>/memory/*.md                (agent memory notes)
//	~/.claude/history.jsonl                                 (prompt history)
//	~/.claude/paste-cache/*.txt                             (large pastes)
//	~/.claude/settings*.json, <project>/.claude/settings*.json
//	~/.claude.json (per-project "allowedTools")
//
// The settings files matter because answering "don't ask again" to a
// permission prompt saves the exact command, secrets included, as an allow
// rule.
type claude struct{}

func (claude) ID() string   { return "claude-code" }
func (claude) Name() string { return "Claude Code" }

func claudeDir(env *Env) string {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return d
	}
	return filepath.Join(env.Home, ".claude")
}

func (c claude) Locations(env *Env) []string {
	return []string{claudeDir(env), filepath.Join(env.Home, ".claude.json")}
}

func (c claude) Discover(env *Env) ([]*Target, error) {
	dir := claudeDir(env)
	var out []*Target
	cwds := map[string]bool{}

	projects := filepath.Join(dir, "projects")
	entries, _ := os.ReadDir(projects)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		projDir := filepath.Join(projects, e.Name())
		walkFiles(projDir, func(p string, _ os.DirEntry) bool {
			return strings.HasSuffix(p, ".jsonl") || claudeSideFile(p) != ""
		}, func(p string) {
			if role := claudeSideFile(p); role != "" {
				// Spilled tool output or agent memory notes.
				if t := newTarget(c.ID(), p, FormatText); t != nil {
					t.Header.Session = claudeSessionFromPath(projects, p)
					t.Whole = plainText(role)
					out = append(out, t)
				}
				return
			}
			t := newTarget(c.ID(), p, FormatJSONL)
			if t == nil {
				return
			}
			t.Line = claudeLine
			t.Header.Session = claudeSessionFromPath(projects, p)
			// Every record carries cwd; read it once for the header and to
			// locate the project's .claude/settings.local.json.
			firstRecords(p, 20, 256<<10, func(v *fastjson.Value) bool {
				if cwd := str(v, "cwd"); cwd != "" {
					t.Header.Project = cwd
					cwds[cwd] = true
					return false
				}
				return true
			})
			out = append(out, t)
		})
	}

	if t := newTarget(c.ID(), filepath.Join(dir, "history.jsonl"), FormatJSONL); t != nil {
		t.Line = claudeHistoryLine
		out = append(out, t)
	}
	walkFiles(filepath.Join(dir, "paste-cache"), func(p string, _ os.DirEntry) bool {
		return strings.HasSuffix(p, ".txt")
	}, func(p string) {
		if t := newTarget(c.ID(), p, FormatText); t != nil {
			t.Whole = plainText(RoleUser)
			out = append(out, t)
		}
	})

	// Settings files with permission rules.
	settings := []string{
		filepath.Join(dir, "settings.json"),
		filepath.Join(dir, "settings.local.json"),
	}
	for cwd := range cwds {
		settings = append(settings,
			filepath.Join(cwd, ".claude", "settings.local.json"),
			filepath.Join(cwd, ".claude", "settings.json"))
	}
	for _, p := range settings {
		if t := newTarget(c.ID(), p, FormatJSON); t != nil {
			t.Header.Project = filepath.Dir(filepath.Dir(p))
			t.Header.Session = "settings"
			t.Whole = genericJSON(RoleConfig)
			out = append(out, t)
		}
	}
	if t := newTarget(c.ID(), filepath.Join(env.Home, ".claude.json"), FormatJSON); t != nil {
		t.Header.Session = "settings"
		t.Whole = claudeGlobalConfig
		out = append(out, t)
	}
	return out, nil
}

// claudeSideFile classifies non-transcript files kept next to sessions:
// <session>/tool-results/* (large tool outputs spilled to disk) and
// memory/*.md (notes the agent saved for future sessions).
func claudeSideFile(p string) Role {
	slash := filepath.ToSlash(p)
	switch {
	case strings.Contains(slash, "/tool-results/"):
		return RoleToolOutput
	case strings.Contains(slash, "/memory/") && strings.HasSuffix(slash, ".md"):
		return RoleSystem
	}
	return ""
}

// claudeSessionFromPath returns the session id for a transcript path:
// <projects>/<proj>/<session>.jsonl or <projects>/<proj>/<session>/subagents/agent-x.jsonl.
func claudeSessionFromPath(projects, p string) string {
	rel, err := filepath.Rel(projects, p)
	if err != nil {
		return strings.TrimSuffix(filepath.Base(p), ".jsonl")
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) >= 3 {
		return parts[1]
	}
	return strings.TrimSuffix(parts[len(parts)-1], ".jsonl")
}

func claudeLine(v *fastjson.Value, h *Header, emit Emit) {
	base := Doc{Project: h.Project, Session: h.Session, Time: timeOf(v.Get("timestamp"))}
	if cwd := str(v, "cwd"); cwd != "" {
		base.Project = cwd
	}
	switch str(v, "type") {
	case "user":
		userRole := RoleUser
		if v.GetBool("isMeta") || v.Exists("toolUseResult") {
			userRole = RoleSystem
		}
		// Read-tool results carry the file in toolUseResult.file.
		resultRole := RoleToolOutput
		if r := v.Get("toolUseResult"); r != nil && (r.Exists("file") || r.Exists("originalFile")) {
			resultRole = RoleFileRead
		}
		content := v.Get("message", "content")
		if content != nil && content.Type() == fastjson.TypeString {
			emitString(content, base, userRole, emit)
		} else {
			for _, item := range content.GetArray() {
				switch str(item, "type") {
				case "text":
					emitString(item.Get("text"), base, userRole, emit)
				case "tool_result":
					emitAll(item.Get("content"), base, resultRole, emit)
				case "image", "document":
					// binary payloads
				default:
					emitAll(item, base, userRole, emit)
				}
			}
		}
		emitAll(v.Get("toolUseResult"), base, resultRole, emit)
	case "assistant":
		for _, item := range v.GetArray("message", "content") {
			switch str(item, "type") {
			case "text":
				emitString(item.Get("text"), base, RoleAssistant, emit)
			case "thinking":
				emitString(item.Get("thinking"), base, RoleAssistant, emit)
			case "redacted_thinking":
			case "tool_use", "server_tool_use":
				emitAll(item.Get("input"), base, RoleToolInput, emit)
			default:
				emitAll(item, base, RoleAssistant, emit)
			}
		}
	case "attachment", "system":
		emitAll(v.Get("attachment"), base, RoleSystem, emit)
		emitAll(v.Get("content"), base, RoleSystem, emit)
	case "api-request-blob", "api-request":
		emitAll(v.Get("message"), base, RoleAPIRequest, emit)
		emitAll(v.Get("params"), base, RoleAPIRequest, emit)
		emitAll(v.Get("tail"), base, RoleAPIRequest, emit)
	case "last-prompt", "queue-operation":
		emitString(v.Get("lastPrompt"), base, RoleUser, emit)
		emitString(v.Get("content"), base, RoleUser, emit)
	case "summary":
		emitString(v.Get("summary"), base, RoleAssistant, emit)
	case "file-history-snapshot", "permission-mode", "mode", "ai-title", "custom-title",
		"atis-latch", "api-request-shape":
		// metadata only
	default:
		emitAll(v, base, RoleOther, emit)
	}
}

func claudeHistoryLine(v *fastjson.Value, h *Header, emit Emit) {
	base := Doc{Project: str(v, "project"), Session: str(v, "sessionId"), Time: timeOf(v.Get("timestamp"))}
	if base.Session == "" {
		base.Session = "prompt-history"
	}
	emitString(v.Get("display"), base, RoleUser, emit)
	if pc := v.GetObject("pastedContents"); pc != nil {
		pc.Visit(func(_ []byte, p *fastjson.Value) {
			emitString(p.Get("content"), base, RoleUser, emit)
		})
	}
}

// claudeGlobalConfig scans the per-project permission rules in ~/.claude.json.
// MCP server credentials configured there on purpose are not reported.
func claudeGlobalConfig(path string, h *Header, emit Emit) error {
	v, err := parseJSONFile(path)
	if err != nil {
		return err
	}
	if projects := v.GetObject("projects"); projects != nil {
		projects.Visit(func(k []byte, p *fastjson.Value) {
			base := Doc{Project: string(k), Session: "settings"}
			emitAll(p.Get("allowedTools"), base, RoleConfig, emit)
		})
	}
	return nil
}
