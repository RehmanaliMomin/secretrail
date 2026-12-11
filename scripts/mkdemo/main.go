// Command mkdemo writes a fake home directory full of synthetic agent
// transcripts, used for the README demo and the VHS tape. Every credential in
// it is generated at run time and is not real.
//
//	go run ./scripts/mkdemo /tmp/secretrail-demo
//	secretrail scan --home /tmp/secretrail-demo
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/RehmanaliMomin/secretrail/internal/fakes"
)

type obj = map[string]any
type arr = []any

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: mkdemo <dir>")
		os.Exit(2)
	}
	home := os.Args[1]
	g := fakes.New(2026)
	day := func(d, h int) string {
		return time.Date(2026, 3, d, h, 15, 0, 0, time.UTC).Format(time.RFC3339Nano)
	}

	anth, gh, aws, stripe := g.Anthropic(), g.GitHubPAT(), g.AWSAccessKeyID(), g.Stripe()
	pgURL, _ := g.PostgresURL()
	key := g.PrivateKeyPEM()
	slack, oa, groq := g.SlackBot(), g.OpenAIProject(), g.Groq()

	// Claude Code: two projects.
	cc := func(proj, sess string, recs ...obj) {
		var lines []string
		for _, r := range recs {
			r["cwd"], r["sessionId"] = proj, sess
			lines = append(lines, mustJSON(r))
		}
		write(filepath.Join(home, ".claude", "projects", strings.ReplaceAll(proj, "/", "-"), sess+".jsonl"), strings.Join(lines, "\n")+"\n")
	}
	shop := filepath.Join(home, "code", "shop-api")
	cc(shop, "7d1e3c52-9a41-4f0e-8a6b-2f7c9d0e1a11",
		obj{"type": "user", "timestamp": day(2, 9), "message": obj{"role": "user", "content": "the deploy fails, here is my env:\nANTHROPIC_API_KEY=" + anth + "\nDATABASE_URL=" + pgURL}},
		obj{"type": "assistant", "timestamp": day(2, 9), "message": obj{"role": "assistant", "content": arr{obj{"type": "tool_use", "id": "t1", "name": "Bash", "input": obj{"command": "cat .env.production"}}}}},
		obj{"type": "user", "timestamp": day(2, 9), "message": obj{"role": "user", "content": arr{obj{"type": "tool_result", "tool_use_id": "t1", "content": "STRIPE_SECRET_KEY=" + stripe + "\nAWS_ACCESS_KEY_ID=" + aws + "\n"}}}},
	)
	cc(shop, "0b6f5a2e-3c4d-4e5f-9a0b-1c2d3e4f5a6b",
		obj{"type": "user", "timestamp": day(9, 14), "message": obj{"role": "user", "content": "push it with this token " + gh}},
	)
	infra := filepath.Join(home, "code", "infra")
	cc(infra, "c3a9e1f0-5b7d-4c2e-8f6a-0d1b2c3d4e5f",
		obj{"type": "assistant", "timestamp": day(12, 11), "message": obj{"role": "assistant", "content": arr{obj{"type": "tool_use", "id": "t2", "name": "Read", "input": obj{"file_path": infra + "/keys/deploy.pem"}}}}},
		obj{"type": "user", "timestamp": day(12, 11), "message": obj{"role": "user", "content": arr{obj{"type": "tool_result", "tool_use_id": "t2", "content": key}}},
			"toolUseResult": obj{"type": "text", "file": obj{"filePath": infra + "/keys/deploy.pem", "content": key}}},
	)
	write(filepath.Join(shop, ".claude", "settings.local.json"),
		`{"permissions":{"allow":["Bash(curl -H \"Authorization: token `+gh+`\" https://api.github.com/repos/acme/shop)"]}}`+"\n")

	// Codex CLI.
	id := "019c3b92-4cf4-79c3-a293-3659eae0700f"
	codex := []obj{
		{"timestamp": day(5, 10), "type": "session_meta", "payload": obj{"id": id, "cwd": shop, "originator": "codex_cli_rs"}},
		{"timestamp": day(5, 10), "type": "response_item", "payload": obj{"type": "message", "role": "user", "content": arr{obj{"type": "input_text", "text": "why is my anthropic key " + anth + " rejected?"}}}},
		{"timestamp": day(5, 10), "type": "response_item", "payload": obj{"type": "function_call", "name": "shell", "call_id": "c1", "arguments": `{"command":["bash","-lc","printenv | grep SLACK"]}`}},
		{"timestamp": day(5, 10), "type": "response_item", "payload": obj{"type": "function_call_output", "call_id": "c1", "output": "SLACK_BOT_TOKEN=" + slack}},
	}
	var cl []string
	for _, r := range codex {
		cl = append(cl, mustJSON(r))
	}
	write(filepath.Join(home, ".codex", "sessions", "2026", "03", "05", "rollout-2026-03-05T10-15-00-"+id+".jsonl"), strings.Join(cl, "\n")+"\n")

	// Gemini CLI.
	gdir := filepath.Join(home, ".gemini", "tmp", "4be1f0c2")
	write(filepath.Join(gdir, ".project_root"), filepath.Join(home, "code", "ml-notebooks"))
	write(filepath.Join(gdir, "chats", "session-2026-03-20T08-00-5e7a9c1d.json"), mustJSON(obj{
		"sessionId": "5e7a9c1d-2b4f-4a6e-8c0d-1f3e5a7c9b2d", "messages": arr{
			obj{"id": "m1", "timestamp": day(20, 8), "type": "user", "content": arr{obj{"text": "switch the notebook to OPENAI_API_KEY=" + oa}}},
			obj{"id": "m2", "timestamp": day(20, 8), "type": "user", "content": arr{obj{"text": "and add groq as fallback: " + groq}}},
		}}))

	// OpenClaw.
	oid := "0092e209-a0c7-4eea-9b0b-dfca4b361d71"
	ol := []string{
		mustJSON(obj{"type": "session", "id": oid, "timestamp": day(22, 19), "cwd": filepath.Join(home, "bots", "standup")}),
		mustJSON(obj{"type": "message", "id": "a", "timestamp": day(22, 19), "message": obj{"role": "user", "content": arr{obj{"type": "text", "text": "post the summary to slack using " + slack}}}}),
	}
	write(filepath.Join(home, ".openclaw", "agents", "main", "sessions", oid+".jsonl"), strings.Join(ol, "\n")+"\n")
	fmt.Println("demo home written to", home)
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func write(path, content string) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		panic(err)
	}
}
