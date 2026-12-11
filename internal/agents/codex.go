package agents

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/valyala/fastjson"
)

func init() { Register(codex{}) }

// codex reads OpenAI Codex CLI rollouts:
//
//	$CODEX_HOME/sessions/YYYY/MM/DD/rollout-*.jsonl
//	$CODEX_HOME/archived_sessions/**/rollout-*.jsonl
//	$CODEX_HOME/history.jsonl
//
// Credentials in auth.json are Codex's own login and are not reported.
type codex struct{}

func (codex) ID() string   { return "codex" }
func (codex) Name() string { return "Codex CLI" }

func codexDir(env *Env) string {
	if d := os.Getenv("CODEX_HOME"); d != "" {
		return d
	}
	return filepath.Join(env.Home, ".codex")
}

func (c codex) Locations(env *Env) []string { return []string{codexDir(env)} }

func (c codex) Discover(env *Env) ([]*Target, error) {
	dir := codexDir(env)
	var out []*Target
	for _, sub := range []string{"sessions", "archived_sessions"} {
		walkFiles(filepath.Join(dir, sub), func(p string, _ os.DirEntry) bool {
			return strings.HasSuffix(p, ".jsonl")
		}, func(p string) {
			t := newTarget(c.ID(), p, FormatJSONL)
			if t == nil {
				return
			}
			t.Line = codexLine
			t.Header.Session = codexSessionID(p)
			firstRecords(p, 5, 256<<10, func(v *fastjson.Value) bool {
				pl := v.Get("payload")
				if pl == nil {
					pl = v
				}
				if id := str(pl, "id"); id != "" && str(v, "type") == "session_meta" {
					t.Header.Session = id
				}
				if cwd := str(pl, "cwd"); cwd != "" {
					t.Header.Project = cwd
					return false
				}
				return true
			})
			out = append(out, t)
		})
	}
	if t := newTarget(c.ID(), filepath.Join(dir, "history.jsonl"), FormatJSONL); t != nil {
		t.Line = func(v *fastjson.Value, h *Header, emit Emit) {
			base := Doc{Session: str(v, "session_id"), Time: timeOf(v.Get("ts"))}
			emitString(v.Get("text"), base, RoleUser, emit)
		}
		out = append(out, t)
	}
	return out, nil
}

// codexSessionID extracts the UUID suffix of rollout-<timestamp>-<uuid>.jsonl.
func codexSessionID(p string) string {
	name := strings.TrimSuffix(filepath.Base(p), ".jsonl")
	if len(name) >= 36 {
		return name[len(name)-36:]
	}
	return name
}

func codexRole(role string) Role {
	switch role {
	case "user":
		return RoleUser
	case "assistant":
		return RoleAssistant
	case "developer", "system":
		return RoleSystem
	}
	return RoleOther
}

func codexLine(v *fastjson.Value, h *Header, emit Emit) {
	base := Doc{Project: h.Project, Session: h.Session, Time: timeOf(v.Get("timestamp"))}
	typ := str(v, "type")
	pl := v.Get("payload")
	if pl == nil {
		// Pre-2025 rollouts store response items at the top level.
		pl, typ = v, "response_item"
	}
	if cwd := str(pl, "cwd"); cwd != "" {
		base.Project = cwd
	}
	switch typ {
	case "session_meta":
		emitAll(pl.Get("instructions"), base, RoleSystem, emit)
		emitAll(pl.Get("base_instructions"), base, RoleSystem, emit)
	case "turn_context":
		emitAll(pl.Get("user_instructions"), base, RoleSystem, emit)
		emitAll(pl.Get("developer_instructions"), base, RoleSystem, emit)
	case "response_item":
		switch str(pl, "type") {
		case "message":
			role := codexRole(str(pl, "role"))
			// Codex injects AGENTS.md and environment context as "user"
			// messages wrapped in XML-ish tags.
			for _, c := range pl.GetArray("content") {
				r := role
				t := c.GetStringBytes("text")
				if r == RoleUser && (hasPrefixTag(t, "<user_instructions>") || hasPrefixTag(t, "<environment_context>") || hasPrefixTag(t, "# AGENTS.md")) {
					r = RoleSystem
				}
				emitString(c.Get("text"), base, r, emit)
			}
		case "function_call", "custom_tool_call", "local_shell_call", "web_search_call":
			emitAll(pl.Get("arguments"), base, RoleToolInput, emit)
			emitAll(pl.Get("input"), base, RoleToolInput, emit)
			emitAll(pl.Get("action"), base, RoleToolInput, emit)
		case "function_call_output", "custom_tool_call_output", "local_shell_call_output":
			emitAll(pl.Get("output"), base, RoleToolOutput, emit)
		case "reasoning":
			emitAll(pl.Get("summary"), base, RoleAssistant, emit)
			emitAll(pl.Get("content"), base, RoleAssistant, emit)
		default:
			emitAll(pl, base, RoleOther, emit)
		}
	case "event_msg":
		switch str(pl, "type") {
		case "user_message":
			emitString(pl.Get("message"), base, RoleUser, emit)
		case "agent_message", "agent_reasoning", "agent_reasoning_raw_content":
			emitString(pl.Get("message"), base, RoleAssistant, emit)
			emitString(pl.Get("text"), base, RoleAssistant, emit)
		case "exec_command_end":
			emitAll(pl.Get("aggregated_output"), base, RoleToolOutput, emit)
			emitAll(pl.Get("formatted_output"), base, RoleToolOutput, emit)
		case "token_count", "task_started", "task_complete", "turn_aborted":
		default:
			emitAll(pl, base, RoleOther, emit)
		}
	case "compacted":
		emitAll(pl.Get("message"), base, RoleAssistant, emit)
		emitAll(pl.Get("replacement_history"), base, RoleOther, emit)
	default:
		emitAll(pl, base, RoleOther, emit)
	}
}

func hasPrefixTag(b []byte, tag string) bool {
	return strings.HasPrefix(strings.TrimSpace(string(b[:min(len(b), 64)])), tag)
}
