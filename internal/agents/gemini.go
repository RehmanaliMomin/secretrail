package agents

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/valyala/fastjson"
)

func init() { Register(gemini{}) }

// gemini reads Gemini CLI state under ~/.gemini/tmp/<project>/:
//
//	chats/session-*.json   (conversation; older releases)
//	chats/session-*.jsonl  (conversation; newer releases)
//	logs.json              (prompt log)
//	checkpoint-*.json      (saved /chat checkpoints)
//	tool-outputs/**        (spilled large tool results)
type gemini struct{}

func (gemini) ID() string   { return "gemini-cli" }
func (gemini) Name() string { return "Gemini CLI" }

func geminiDir(env *Env) string {
	if d := os.Getenv("GEMINI_CLI_HOME"); d != "" {
		return filepath.Join(d, ".gemini")
	}
	return filepath.Join(env.Home, ".gemini")
}

func (g gemini) Locations(env *Env) []string { return []string{filepath.Join(geminiDir(env), "tmp")} }

func (g gemini) Discover(env *Env) ([]*Target, error) {
	tmp := filepath.Join(geminiDir(env), "tmp")
	entries, _ := os.ReadDir(tmp)
	var out []*Target
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "bin" {
			continue
		}
		pdir := filepath.Join(tmp, e.Name())
		project := e.Name()
		if b, err := os.ReadFile(filepath.Join(pdir, ".project_root")); err == nil {
			project = strings.TrimSpace(string(b))
		}
		walkFiles(pdir, func(string, os.DirEntry) bool { return true }, func(p string) {
			rel, _ := filepath.Rel(pdir, p)
			rel = filepath.ToSlash(rel)
			name := filepath.Base(p)
			var t *Target
			switch {
			case strings.HasPrefix(rel, "chats/") && strings.HasSuffix(name, ".jsonl"):
				if t = newTarget(g.ID(), p, FormatJSONL); t != nil {
					t.Line = geminiLine
				}
			case strings.HasPrefix(rel, "chats/") && strings.HasSuffix(name, ".json"),
				strings.HasPrefix(name, "checkpoint") && strings.HasSuffix(name, ".json"):
				if t = newTarget(g.ID(), p, FormatJSON); t != nil {
					t.Whole = geminiChatFile
				}
			case name == "logs.json":
				if t = newTarget(g.ID(), p, FormatJSON); t != nil {
					t.Whole = geminiLogs
				}
			case strings.HasPrefix(rel, "tool-outputs/"):
				if t = newTarget(g.ID(), p, FormatText); t != nil {
					t.Whole = plainText(RoleToolOutput)
				}
			}
			if t == nil {
				return
			}
			t.Header.Project = project
			t.Header.Session = geminiSessionFromName(name)
			out = append(out, t)
		})
	}
	return out, nil
}

func geminiSessionFromName(name string) string {
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".jsonl"), ".json")
	return strings.TrimPrefix(name, "session-")
}

// geminiMessage handles one entry of a chat's "messages" array.
func geminiMessage(m *fastjson.Value, base Doc, emit Emit) {
	base.Time = timeOf(m.Get("timestamp"))
	switch str(m, "type") {
	case "user":
		emitAll(m.Get("content"), base, RoleUser, emit)
	case "gemini", "model":
		emitAll(m.Get("content"), base, RoleAssistant, emit)
		emitAll(m.Get("thoughts"), base, RoleAssistant, emit)
		for _, tc := range m.GetArray("toolCalls") {
			emitAll(tc.Get("args"), base, RoleToolInput, emit)
			emitAll(tc.Get("result"), base, RoleToolOutput, emit)
			emitAll(tc.Get("resultDisplay"), base, RoleToolOutput, emit)
		}
	case "info", "error", "warning":
		emitAll(m.Get("content"), base, RoleSystem, emit)
	default:
		// Older chat format: {role, parts:[{text}|{functionCall}|{functionResponse}]}
		role := RoleOther
		switch str(m, "role") {
		case "user":
			role = RoleUser
		case "model":
			role = RoleAssistant
		}
		for _, part := range m.GetArray("parts") {
			switch {
			case part.Exists("functionCall"):
				emitAll(part.Get("functionCall", "args"), base, RoleToolInput, emit)
			case part.Exists("functionResponse"):
				emitAll(part.Get("functionResponse", "response"), base, RoleToolOutput, emit)
			default:
				emitAll(part, base, role, emit)
			}
		}
		if !m.Exists("parts") {
			emitAll(m, base, RoleOther, emit)
		}
	}
}

func geminiLine(v *fastjson.Value, h *Header, emit Emit) {
	if v.Exists("$set") || (v.Exists("kind") && v.Exists("projectHash")) {
		return // header / metadata update
	}
	geminiMessage(v, Doc{Project: h.Project, Session: h.Session}, emit)
}

func geminiChatFile(path string, h *Header, emit Emit) error {
	v, err := parseJSONFile(path)
	if err != nil {
		return err
	}
	base := Doc{Project: h.Project, Session: h.Session}
	if id := str(v, "sessionId"); id != "" {
		base.Session = id
	}
	msgs := v.GetArray("messages")
	if msgs == nil && v.Type() == fastjson.TypeArray { // checkpoint: bare history array
		msgs, _ = v.Array()
	}
	for i, m := range msgs {
		base.Line = i + 1
		geminiMessage(m, base, emit)
	}
	return nil
}

func geminiLogs(path string, h *Header, emit Emit) error {
	v, err := parseJSONFile(path)
	if err != nil {
		return err
	}
	arr, _ := v.Array()
	for i, e := range arr {
		base := Doc{Project: h.Project, Session: str(e, "sessionId"), Time: timeOf(e.Get("timestamp")), Line: i + 1}
		role := RoleUser
		if t := str(e, "type"); t != "" && t != "user" {
			role = RoleOther
		}
		emitString(e.Get("message"), base, role, emit)
	}
	return nil
}
