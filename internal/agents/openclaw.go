package agents

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/valyala/fastjson"
)

func init() { Register(openclaw{}) }

// openclaw reads OpenClaw (formerly Clawdbot / Moltbot) agent sessions:
//
//	~/.openclaw/agents/<agent>/sessions/<id>.jsonl
//	~/.openclaw/agents/<agent>/sessions/<id>.trajectory.jsonl
//	~/.openclaw/cron/runs/*.jsonl
//
// Legacy state directories (~/.clawdbot, ~/.moltbot) are scanned too; when
// they are symlinks to ~/.openclaw the files are only scanned once.
type openclaw struct{}

func (openclaw) ID() string   { return "openclaw" }
func (openclaw) Name() string { return "OpenClaw" }

func (o openclaw) roots(env *Env) []string {
	if d := os.Getenv("OPENCLAW_STATE_DIR"); d != "" {
		return []string{d}
	}
	var roots []string
	seen := map[string]bool{}
	for _, n := range []string{".openclaw", ".clawdbot", ".moltbot"} {
		p := filepath.Join(env.Home, n)
		real, err := filepath.EvalSymlinks(p)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		roots = append(roots, real)
	}
	return roots
}

func (o openclaw) Locations(env *Env) []string {
	return []string{filepath.Join(env.Home, ".openclaw"), filepath.Join(env.Home, ".clawdbot"), filepath.Join(env.Home, ".moltbot")}
}

func (o openclaw) Discover(env *Env) ([]*Target, error) {
	var out []*Target
	for _, root := range o.roots(env) {
		agentsDir := filepath.Join(root, "agents")
		entries, _ := os.ReadDir(agentsDir)
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			agentName := e.Name()
			walkFiles(filepath.Join(agentsDir, agentName, "sessions"), func(p string, _ os.DirEntry) bool {
				return strings.HasSuffix(p, ".jsonl")
			}, func(p string) {
				t := newTarget(o.ID(), p, FormatJSONL)
				if t == nil {
					return
				}
				name := filepath.Base(p)
				if strings.HasSuffix(name, ".trajectory.jsonl") {
					t.Line = openclawTrajectoryLine
					t.Header.Session = strings.TrimSuffix(name, ".trajectory.jsonl")
					firstRecords(p, 5, 256<<10, func(v *fastjson.Value) bool {
						if wd := str(v, "workspaceDir"); wd != "" {
							t.Header.Project = wd
							return false
						}
						return true
					})
				} else {
					t.Line = openclawLine
					t.Header.Session = strings.TrimSuffix(name, ".jsonl")
					firstRecords(p, 3, 64<<10, func(v *fastjson.Value) bool {
						if str(v, "type") == "session" {
							t.Header.Project = str(v, "cwd")
							if id := str(v, "id"); id != "" {
								t.Header.Session = id
							}
							return false
						}
						return true
					})
				}
				if t.Header.Project == "" {
					t.Header.Project = "agent:" + agentName
				}
				out = append(out, t)
			})
		}
		walkFiles(filepath.Join(root, "cron", "runs"), func(p string, _ os.DirEntry) bool {
			return strings.HasSuffix(p, ".jsonl")
		}, func(p string) {
			if t := newTarget(o.ID(), p, FormatJSONL); t != nil {
				t.Header.Project = "cron"
				t.Header.Session = strings.TrimSuffix(filepath.Base(p), ".jsonl")
				t.Line = func(v *fastjson.Value, h *Header, emit Emit) {
					base := Doc{Project: h.Project, Session: h.Session, Time: timeOf(v.Get("ts"))}
					emitAll(v.Get("summary"), base, RoleAssistant, emit)
					emitAll(v.Get("error"), base, RoleToolOutput, emit)
					emitAll(v.Get("diagnostics"), base, RoleOther, emit)
				}
				out = append(out, t)
			}
		})
	}
	return out, nil
}

func openclawLine(v *fastjson.Value, h *Header, emit Emit) {
	base := Doc{Project: h.Project, Session: h.Session, Time: timeOf(v.Get("timestamp"))}
	switch str(v, "type") {
	case "message":
		m := v.Get("message")
		switch str(m, "role") {
		case "user":
			emitAll(m.Get("content"), base, RoleUser, emit)
		case "assistant":
			for _, c := range m.GetArray("content") {
				switch str(c, "type") {
				case "toolCall", "tool_use":
					emitAll(c.Get("arguments"), base, RoleToolInput, emit)
					emitAll(c.Get("input"), base, RoleToolInput, emit)
				case "thinking":
					emitString(c.Get("thinking"), base, RoleAssistant, emit)
				case "image":
				default:
					emitAll(c.Get("text"), base, RoleAssistant, emit)
				}
			}
			emitString(m.Get("errorMessage"), base, RoleSystem, emit)
		case "toolResult", "tool":
			emitAll(m.Get("content"), base, RoleToolOutput, emit)
			emitAll(m.Get("details"), base, RoleToolOutput, emit)
		default:
			emitAll(m, base, RoleOther, emit)
		}
	case "session", "model_change", "thinking_level_change":
	default:
		emitAll(v, base, RoleOther, emit)
	}
}

func openclawTrajectoryLine(v *fastjson.Value, h *Header, emit Emit) {
	base := Doc{Project: h.Project, Session: h.Session, Time: timeOf(v.Get("ts"))}
	if wd := str(v, "workspaceDir"); wd != "" {
		base.Project = wd
	}
	d := v.Get("data")
	switch str(v, "type") {
	case "prompt.submitted":
		emitAll(d.Get("prompt"), base, RoleUser, emit)
		emitAll(d.Get("systemPrompt"), base, RoleSystem, emit)
		emitAll(d.Get("messages"), base, RoleAPIRequest, emit)
	case "context.compiled":
		emitAll(d, base, RoleAPIRequest, emit)
	case "model.completed", "trace.artifacts":
		emitAll(d.Get("assistantTexts"), base, RoleAssistant, emit)
		emitAll(d.Get("messagesSnapshot"), base, RoleAPIRequest, emit)
		emitAll(d.Get("messagingToolSentTexts"), base, RoleToolInput, emit)
		emitAll(d.Get("toolMetas"), base, RoleToolOutput, emit)
	case "trace.metadata":
		emitAll(d, base, RoleSystem, emit)
	default:
		emitAll(d, base, RoleOther, emit)
	}
}
