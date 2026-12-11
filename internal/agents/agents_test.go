package agents_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/RehmanaliMomin/secretrail/internal/agents"
	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/RehmanaliMomin/secretrail/internal/fakes"
	"github.com/RehmanaliMomin/secretrail/internal/scan"
)

// The fixtures below are synthetic, but mirror the on-disk structure of each
// agent's real files (field names, nesting, file layout).

func isolate(t *testing.T) string {
	t.Helper()
	for _, k := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME", "OPENCLAW_STATE_DIR", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(k, "")
	}
	return t.TempDir()
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func jsonl(t *testing.T, records ...any) string {
	t.Helper()
	var b strings.Builder
	for _, r := range records {
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String()
}

type obj = map[string]any
type arr = []any

func scanAgent(t *testing.T, home, agentID string) *scan.Result {
	t.Helper()
	a := agents.ByID(agentID)
	if a == nil {
		t.Fatalf("agent %s not registered", agentID)
	}
	targets, err := a.Discover(&agents.Env{Home: home})
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) == 0 {
		t.Fatalf("%s: no targets discovered", agentID)
	}
	det, err := detect.New(detect.Options{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), scan.Config{Detector: det, Workers: 4, ContextRadius: 20}, targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) > 0 {
		t.Fatalf("scan errors: %v", res.Errors)
	}
	return res
}

// expect asserts that a finding for rule exists with the given role, project
// and session, and returns it.
func expect(t *testing.T, res *scan.Result, rule string, role agents.Role, project, session string) *scan.Finding {
	t.Helper()
	for _, f := range res.Findings {
		if f.RuleID != rule {
			continue
		}
		for _, l := range f.Locations {
			if l.Role == role && (project == "" || l.Project == project) && (session == "" || l.Session == session) {
				return f
			}
		}
		t.Errorf("%s found but not as role=%s project=%s session=%s: %+v", rule, role, project, session, f.Locations)
		return f
	}
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.RuleID)
	}
	t.Errorf("no %s finding; got %v", rule, got)
	return nil
}

func TestClaudeCode(t *testing.T) {
	home := isolate(t)
	g := fakes.New(10)
	proj := filepath.Join(home, "work", "shop")
	sess := "5b0c6a8e-1111-4222-8333-944455556666"
	aws, gh, anth, stripe, slack := g.AWSAccessKeyID(), g.GitHubPAT(), g.Anthropic(), g.Stripe(), g.SlackBot()
	key := g.PrivateKeyPEM()
	base := obj{"cwd": proj, "sessionId": sess, "version": "2.1.0", "gitBranch": "main", "uuid": "u1", "parentUuid": nil}
	with := func(extra obj) obj {
		m := obj{}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	transcript := jsonl(t,
		with(obj{"type": "user", "timestamp": "2026-03-01T10:00:00.000Z",
			"message": obj{"role": "user", "content": "deploy with AWS_ACCESS_KEY_ID=" + aws}}),
		with(obj{"type": "assistant", "timestamp": "2026-03-01T10:00:05.000Z",
			"message": obj{"role": "assistant", "content": arr{
				obj{"type": "thinking", "thinking": "I should run the deploy.", "signature": g.GitHubPAT()},
				obj{"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": obj{"command": "gh auth login --with-token <<< " + gh}},
			}}}),
		with(obj{"type": "user", "timestamp": "2026-03-01T10:00:09.000Z",
			"message": obj{"role": "user", "content": arr{
				obj{"type": "tool_result", "tool_use_id": "toolu_1", "content": "Logged in. Slack token on file: " + slack},
			}},
			"toolUseResult": obj{"stdout": "Logged in. Slack token on file: " + slack, "stderr": ""}}),
		with(obj{"type": "user", "timestamp": "2026-03-01T10:01:00.000Z",
			"message":       obj{"role": "user", "content": arr{obj{"type": "tool_result", "tool_use_id": "toolu_2", "content": arr{obj{"type": "text", "text": key}}}}},
			"toolUseResult": obj{"type": "text", "file": obj{"filePath": proj + "/deploy.pem", "content": key}}}),
		with(obj{"type": "user", "timestamp": "2026-03-01T10:02:00.000Z",
			"message": obj{"role": "user", "content": arr{
				obj{"type": "image", "source": obj{"type": "base64", "media_type": "image/png", "data": strings.Repeat("iVBORw0KGgoAAAANSUhEUgAA", 400)}},
			}}}),
	)
	projects := filepath.Join(home, ".claude", "projects", "-work-shop")
	writeFile(t, filepath.Join(projects, sess+".jsonl"), transcript)
	// Subagent transcript belongs to the parent session.
	writeFile(t, filepath.Join(projects, sess, "subagents", "agent-a1.jsonl"), jsonl(t,
		with(obj{"type": "user", "timestamp": "2026-03-01T10:03:00.000Z", "isSidechain": true,
			"message": obj{"role": "user", "content": "use the anthropic key " + anth}})))
	writeFile(t, filepath.Join(projects, sess, "tool-results", "toolu_9.txt"), "line 1\nline 2\nGROQ="+g.Groq()+"\n")
	writeFile(t, filepath.Join(projects, "memory", "notes.md"), "# Notes\n- staging uses "+g.GoogleAPIKey()+"\n")
	writeFile(t, filepath.Join(home, ".claude", "history.jsonl"), jsonl(t,
		obj{"display": "[Pasted text #1]", "pastedContents": obj{"1": obj{"id": 1, "type": "text", "content": "STRIPE_KEY=" + stripe}},
			"timestamp": 1772359200000, "project": proj, "sessionId": sess}))
	// "Don't ask again" stores the exact command as an allow rule.
	writeFile(t, filepath.Join(proj, ".claude", "settings.local.json"),
		`{"permissions":{"allow":["Bash(curl -H \"Authorization: Bearer `+gh+`\" https://api.github.com/user)"]}}`)

	res := scanAgent(t, home, "claude-code")
	f := expect(t, res, "aws-access-token", agents.RoleUser, proj, sess)
	if f != nil && (f.FirstSeen.Format("2006-01-02") != "2026-03-01" || f.Count != 1) {
		t.Errorf("aws: first seen %v count %d", f.FirstSeen, f.Count)
	}
	expect(t, res, "github-pat", agents.RoleToolInput, proj, sess)
	expect(t, res, "github-pat", agents.RoleConfig, proj, "settings")
	expect(t, res, "slack-bot-token", agents.RoleToolOutput, proj, sess)
	expect(t, res, "private-key", agents.RoleFileRead, proj, sess)
	expect(t, res, "anthropic-api-key", agents.RoleUser, proj, sess)
	expect(t, res, "stripe-access-token", agents.RoleUser, proj, sess)
	if f := expect(t, res, "groq-api-key", agents.RoleToolOutput, "", sess); f != nil && f.Locations[0].Line != 3 {
		t.Errorf("spilled tool output line = %d, want 3", f.Locations[0].Line)
	}
	expect(t, res, "gcp-api-key", agents.RoleSystem, "", "")
	// The thinking signature is skipped, so only one GitHub token exists.
	n := 0
	for _, f := range res.Findings {
		if f.RuleID == "github-pat" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want exactly 1 github-pat (signature must be skipped), got %d", n)
	}
	// Slack token appears in tool_result and toolUseResult on the same line:
	// one occurrence.
	for _, f := range res.Findings {
		if f.RuleID == "slack-bot-token" && f.Count != 1 {
			t.Errorf("slack occurrences = %d, want 1", f.Count)
		}
	}
}

func TestCodex(t *testing.T) {
	home := isolate(t)
	g := fakes.New(11)
	aws, gh, groq := g.AWSAccessKeyID(), g.GitHubPAT(), g.Groq()
	id := "019c3b92-4cf4-79c3-a293-3659eae0700f"
	path := filepath.Join(home, ".codex", "sessions", "2026", "02", "08", "rollout-2026-02-08T10-16-09-"+id+".jsonl")
	ts := "2026-02-08T10:16:09.123Z"
	writeFile(t, path, jsonl(t,
		obj{"timestamp": ts, "type": "session_meta", "payload": obj{"id": id, "cwd": "/src/api", "originator": "codex_cli_rs", "cli_version": "0.98.0", "timestamp": ts}},
		obj{"timestamp": ts, "type": "turn_context", "payload": obj{"cwd": "/src/api", "model": "gpt-5", "user_instructions": "be brief"}},
		obj{"timestamp": ts, "type": "response_item", "payload": obj{"type": "message", "role": "user", "content": arr{obj{"type": "input_text", "text": "set GROQ_API_KEY=" + groq}}}},
		obj{"timestamp": ts, "type": "response_item", "payload": obj{"type": "reasoning", "summary": arr{}, "encrypted_content": g.GitHubPAT()}},
		obj{"timestamp": ts, "type": "response_item", "payload": obj{"type": "function_call", "name": "shell", "call_id": "c1",
			"arguments": `{"command":["bash","-lc","git push https://x:` + gh + `@github.com/o/r.git"]}`}},
		obj{"timestamp": ts, "type": "response_item", "payload": obj{"type": "function_call_output", "call_id": "c1", "output": `{"output":"aws_access_key_id = ` + aws + `\n","metadata":{"exit_code":0}}`}},
		obj{"timestamp": ts, "type": "event_msg", "payload": obj{"type": "token_count", "info": nil}},
	))
	writeFile(t, filepath.Join(home, ".codex", "history.jsonl"), jsonl(t, obj{"session_id": id, "ts": 1770545769, "text": "set GROQ_API_KEY=" + groq}))

	res := scanAgent(t, home, "codex")
	expect(t, res, "groq-api-key", agents.RoleUser, "/src/api", id)
	expect(t, res, "github-pat", agents.RoleToolInput, "/src/api", id)
	expect(t, res, "aws-access-token", agents.RoleToolOutput, "/src/api", id)
	for _, f := range res.Findings {
		if f.RuleID == "github-pat" && f.Count != 1 {
			t.Errorf("encrypted_content must be skipped; github-pat count %d", f.Count)
		}
		if f.RuleID == "groq-api-key" && (f.Count != 2 || f.Sessions != 1) {
			t.Errorf("groq: count %d sessions %d, want 2/1", f.Count, f.Sessions)
		}
	}
}

func TestGeminiCLI(t *testing.T) {
	home := isolate(t)
	g := fakes.New(12)
	gcp, gh, oa := g.GoogleAPIKey(), g.GitHubPAT(), g.OpenAIProject()
	pdir := filepath.Join(home, ".gemini", "tmp", "0e1f2a")
	writeFile(t, filepath.Join(pdir, ".project_root"), "/home/dev/site")
	writeFile(t, filepath.Join(pdir, "chats", "session-2026-03-27T05-19-96b385d8.json"), mustJSON(t, obj{
		"sessionId": "96b385d8-aaaa-bbbb-cccc-ddddeeeeffff", "projectHash": "0e1f2a", "kind": "main",
		"startTime": "2026-03-27T05:19:00.000Z", "lastUpdated": "2026-03-27T05:30:00.000Z",
		"messages": arr{
			obj{"id": "m1", "timestamp": "2026-03-27T05:19:10.000Z", "type": "user", "content": arr{obj{"text": "my key is " + gcp}}},
			obj{"id": "m2", "timestamp": "2026-03-27T05:19:20.000Z", "type": "gemini", "content": "Running it.", "model": "gemini-2.5-pro",
				"thoughts": arr{}, "toolCalls": arr{obj{"id": "t1", "name": "run_shell_command",
					"args":   obj{"command": "export GITHUB_TOKEN=" + gh},
					"result": arr{obj{"functionResponse": obj{"id": "t1", "name": "run_shell_command", "response": obj{"output": "ok"}}}}}}},
		},
	}))
	writeFile(t, filepath.Join(pdir, "chats", "session-2026-05-10T18-31-84ccaa1b.jsonl"), jsonl(t,
		obj{"sessionId": "84ccaa1b-0000", "projectHash": "0e1f2a", "startTime": "2026-05-10T18:31:00Z", "lastUpdated": "2026-05-10T18:31:00Z", "kind": "main"},
		obj{"id": "m1", "timestamp": "2026-05-10T18:31:05Z", "type": "user", "content": arr{obj{"text": "use " + oa}}},
		obj{"$set": obj{"lastUpdated": "2026-05-10T18:31:06Z"}},
	))
	writeFile(t, filepath.Join(pdir, "logs.json"), mustJSON(t, arr{
		obj{"sessionId": "96b385d8-aaaa-bbbb-cccc-ddddeeeeffff", "messageId": 0, "type": "user", "message": "my key is " + gcp, "timestamp": "2026-03-27T05:19:10.000Z"},
	}))

	res := scanAgent(t, home, "gemini-cli")
	f := expect(t, res, "gcp-api-key", agents.RoleUser, "/home/dev/site", "")
	if f != nil && f.Count != 2 {
		t.Errorf("gcp key count %d, want 2 (chat + logs)", f.Count)
	}
	expect(t, res, "github-pat", agents.RoleToolInput, "/home/dev/site", "")
	expect(t, res, "openai-api-key", agents.RoleUser, "/home/dev/site", "")
}

func TestOpenClaw(t *testing.T) {
	home := isolate(t)
	g := fakes.New(13)
	anth, slack := g.Anthropic(), g.SlackBot()
	dir := filepath.Join(home, ".openclaw", "agents", "main", "sessions")
	id := "0092e209-a0c7-4eea-9b0b-dfca4b361d71"
	writeFile(t, filepath.Join(dir, id+".jsonl"), jsonl(t,
		obj{"type": "session", "version": 3, "id": id, "timestamp": "2026-04-01T08:00:00.000Z", "cwd": "/home/dev/bot"},
		obj{"type": "message", "id": "a", "parentId": nil, "timestamp": "2026-04-01T08:00:01.000Z",
			"message": obj{"role": "user", "content": arr{obj{"type": "text", "text": "here is my key " + anth}}, "timestamp": 1775030401000}},
		obj{"type": "message", "id": "b", "parentId": "a", "timestamp": "2026-04-01T08:00:02.000Z",
			"message": obj{"role": "assistant", "content": arr{obj{"type": "toolCall", "id": "t1", "name": "exec", "arguments": obj{"command": "cat .env"}}}}},
		obj{"type": "message", "id": "c", "parentId": "b", "timestamp": "2026-04-01T08:00:03.000Z",
			"message": obj{"role": "toolResult", "toolCallId": "t1", "toolName": "exec", "isError": false, "content": arr{obj{"type": "text", "text": "SLACK_BOT_TOKEN=" + slack}}}},
	))
	// The legacy ~/.moltbot path is a symlink to ~/.openclaw: scan once.
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(home, ".openclaw"), filepath.Join(home, ".moltbot")); err != nil {
			t.Fatal(err)
		}
	}
	res := scanAgent(t, home, "openclaw")
	f := expect(t, res, "anthropic-api-key", agents.RoleUser, "/home/dev/bot", id)
	if f != nil && f.Count != 1 {
		t.Errorf("symlinked legacy dir scanned twice: count %d", f.Count)
	}
	expect(t, res, "slack-bot-token", agents.RoleToolOutput, "/home/dev/bot", id)
}

func TestCursor(t *testing.T) {
	home := isolate(t)
	g := fakes.New(14)
	gh, stripe, aws := g.GitHubPAT(), g.Stripe(), g.AWSAccessKeyID()
	var user string
	switch runtime.GOOS {
	case "darwin":
		user = filepath.Join(home, "Library", "Application Support", "Cursor", "User")
	case "windows":
		t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
		user = filepath.Join(home, "AppData", "Roaming", "Cursor", "User")
	default:
		user = filepath.Join(home, ".config", "Cursor", "User")
	}
	composer := "966d0d37-316a-4a84-a35a-756183cdd726"
	makeDB(t, filepath.Join(user, "globalStorage", "state.vscdb"), map[string]string{}, map[string]string{
		"bubbleId:" + composer + ":b1": mustJSON(t, obj{"_v": 3, "type": 1, "bubbleId": "b1", "text": "token " + gh, "richText": `{"root":{"children":[{"text":"token ` + gh + `"}]}}`, "createdAt": "2026-02-20T09:00:00.000Z"}),
		"bubbleId:" + composer + ":b2": mustJSON(t, obj{"_v": 3, "type": 2, "bubbleId": "b2", "text": "",
			"toolFormerData": obj{"name": "run_terminal_cmd", "rawArgs": `{"command":"env"}`, "result": `{"output":"STRIPE_SECRET_KEY=` + stripe + `"}`}}),
		"composerData:" + composer: mustJSON(t, obj{"_v": 10, "composerId": composer, "createdAt": 1771578000000, "speculativeSummarizationEncryptionKey": g.GitHubPAT()}),
	})
	ws := filepath.Join(user, "workspaceStorage", "b3ad789a20ec6c31b4e6baf3192ff36b")
	writeFile(t, filepath.Join(ws, "workspace.json"), `{"folder":"file:///Users/dev/Projects/app"}`)
	makeDB(t, filepath.Join(ws, "state.vscdb"), map[string]string{
		"aiService.prompts":    mustJSON(t, arr{obj{"text": "why does " + aws + " not work", "commandType": 4}}),
		"workbench.colorTheme": `"dark"`,
	}, nil)

	res := scanAgent(t, home, "cursor")
	f := expect(t, res, "github-pat", agents.RoleUser, "", composer)
	if f != nil && f.Count != 1 {
		t.Errorf("github-pat count %d (richText duplicate and encryption key must be skipped)", f.Count)
	}
	expect(t, res, "stripe-access-token", agents.RoleToolOutput, "", composer)
	expect(t, res, "aws-access-token", agents.RoleUser, "/Users/dev/Projects/app", "")
}

func TestPathTargets(t *testing.T) {
	dir := t.TempDir()
	g := fakes.New(15)
	gh := g.GitHubPAT()
	writeFile(t, filepath.Join(dir, "notes.txt"), "line one\nline two\ntoken="+gh+"\n")
	writeFile(t, filepath.Join(dir, ".git", "config"), "token="+gh)
	targets := agents.PathTargets([]string{dir})
	if len(targets) != 1 {
		t.Fatalf("want 1 target (skip .git), got %d", len(targets))
	}
	det, _ := detect.New(detect.Options{})
	res, err := scan.Run(context.Background(), scan.Config{Detector: det}, targets)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Locations[0].Line != 3 {
		t.Fatalf("want github-pat on line 3, got %+v", res.Findings)
	}
}

func TestAllAgentsDiscoverEmptyHome(t *testing.T) {
	home := isolate(t)
	for _, a := range agents.All() {
		ts, err := a.Discover(&agents.Env{Home: home})
		if err != nil || len(ts) != 0 {
			t.Errorf("%s: empty home gave %d targets, err %v", a.ID(), len(ts), err)
		}
		if a.Name() == "" || len(a.Locations(&agents.Env{Home: home})) == 0 {
			t.Errorf("%s: missing name or locations", a.ID())
		}
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func makeDB(t *testing.T, path string, items, kv map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{
		`CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)`,
		`CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range items {
		if _, err := db.Exec(`INSERT INTO ItemTable VALUES (?, ?)`, k, []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range kv {
		if _, err := db.Exec(`INSERT INTO cursorDiskKV VALUES (?, ?)`, k, []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCursorWAL checks that rows still in the write-ahead log (Cursor running,
// not yet checkpointed) are found, without modifying the live database.
func TestCursorWAL(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("path layout covered on darwin/linux")
	}
	home := isolate(t)
	g := fakes.New(16)
	gh := g.GitHubPAT()
	user := filepath.Join(home, ".config", "Cursor", "User")
	if runtime.GOOS == "darwin" {
		user = filepath.Join(home, "Library", "Application Support", "Cursor", "User")
	}
	path := filepath.Join(user, "globalStorage", "state.vscdb")
	makeDB(t, path, nil, nil)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{`PRAGMA journal_mode=WAL`, `PRAGMA wal_autocheckpoint=0`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO cursorDiskKV VALUES (?, ?)`, "bubbleId:c1:b1", []byte(`{"type":1,"text":"token `+gh+`"}`)); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path + "-wal"); err != nil || fi.Size() == 0 {
		t.Fatalf("expected a non-empty WAL: %v", err)
	}
	before, _ := os.ReadFile(path)
	res := scanAgent(t, home, "cursor")
	expect(t, res, "github-pat", agents.RoleUser, "", "c1")
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("live database was modified")
	}
}
