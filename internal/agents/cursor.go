package agents

import (
	"database/sql"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/valyala/fastjson"
	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo)
)

func init() { Register(cursor{}) }

// cursor reads Cursor's chat history, which lives in VS Code-style SQLite
// key/value stores:
//
//	<User>/globalStorage/state.vscdb     cursorDiskKV: bubbleId:*, composerData:*, ...
//	<User>/workspaceStorage/*/state.vscdb ItemTable: aiService.prompts, chat data
//	~/.cursor/chats/**/store.db           cursor-agent CLI sessions
//
// where <User> is ~/Library/Application Support/Cursor/User on macOS,
// ~/.config/Cursor/User on Linux and %APPDATA%\Cursor\User on Windows.
// Databases are opened read-only; if a write-ahead log is present the
// database is first copied to a private temp directory so that recent,
// un-checkpointed messages are included without touching Cursor's files.
type cursor struct{}

func (cursor) ID() string   { return "cursor" }
func (cursor) Name() string { return "Cursor" }

func cursorUserDir(env *Env) string {
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(env.Home, "Library", "Application Support", "Cursor", "User")
	case "windows":
		if a := os.Getenv("APPDATA"); a != "" {
			return filepath.Join(a, "Cursor", "User")
		}
		return filepath.Join(env.Home, "AppData", "Roaming", "Cursor", "User")
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "Cursor", "User")
	}
	return filepath.Join(env.Home, ".config", "Cursor", "User")
}

func (c cursor) Locations(env *Env) []string {
	return []string{cursorUserDir(env), filepath.Join(env.Home, ".cursor", "chats")}
}

func (c cursor) Discover(env *Env) ([]*Target, error) {
	user := cursorUserDir(env)
	var out []*Target
	if t := newTarget(c.ID(), filepath.Join(user, "globalStorage", "state.vscdb"), FormatSQLite); t != nil {
		t.Header.Project = "(global)"
		t.Whole = cursorStateDB
		out = append(out, t)
	}
	ws, _ := os.ReadDir(filepath.Join(user, "workspaceStorage"))
	for _, e := range ws {
		dir := filepath.Join(user, "workspaceStorage", e.Name())
		t := newTarget(c.ID(), filepath.Join(dir, "state.vscdb"), FormatSQLite)
		if t == nil {
			continue
		}
		t.Header.Project = cursorWorkspaceFolder(dir)
		t.Header.Session = "workspace:" + e.Name()
		t.Whole = cursorStateDB
		out = append(out, t)
	}
	walkFiles(filepath.Join(env.Home, ".cursor", "chats"), func(p string, _ os.DirEntry) bool {
		return filepath.Base(p) == "store.db"
	}, func(p string) {
		if t := newTarget(c.ID(), p, FormatSQLite); t != nil {
			t.Header.Session = filepath.Base(filepath.Dir(p))
			t.Whole = cursorAgentStore
			out = append(out, t)
		}
	})
	return out, nil
}

func cursorWorkspaceFolder(dir string) string {
	v, err := parseJSONFile(filepath.Join(dir, "workspace.json"))
	if err != nil {
		return filepath.Base(dir)
	}
	for _, k := range []string{"folder", "workspace", "configuration"} {
		if s := str(v, k); s != "" {
			if u, err := url.Parse(s); err == nil && u.Path != "" {
				return u.Path
			}
			return s
		}
	}
	return filepath.Base(dir)
}

// openSQLiteRO opens a database without ever writing to it or its sidecar
// files. The returned cleanup must be called.
func openSQLiteRO(path string) (*sql.DB, func(), error) {
	noop := func() {}
	open := func(p string, immutable bool) (*sql.DB, error) {
		q := "?mode=ro"
		if immutable {
			q += "&immutable=1"
		}
		p = filepath.ToSlash(p)
		if len(p) > 1 && p[1] == ':' { // Windows drive letter: file:///C:/...
			p = "/" + p
		}
		u := url.URL{Path: p}
		dsn := "file://" + u.EscapedPath() + q
		db, err := sql.Open("sqlite", dsn)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(1)
		return db, db.Ping()
	}
	if fi, err := os.Stat(path + "-wal"); err != nil || fi.Size() == 0 {
		db, err := open(path, true)
		return db, func() {
			if db != nil {
				db.Close()
			}
		}, err
	}
	// A WAL holds recent writes: copy db + wal to a private temp dir.
	tmp, err := os.MkdirTemp("", "secretrail-sqlite-")
	if err != nil {
		return nil, noop, err
	}
	cleanup := func() { os.RemoveAll(tmp) }
	dst := filepath.Join(tmp, "db.sqlite")
	for _, suffix := range []string{"", "-wal"} {
		if err := copyFile(path+suffix, dst+suffix); err != nil {
			cleanup()
			return nil, noop, err
		}
	}
	db, err := open(dst, false)
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	return db, func() { db.Close(); cleanup() }, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func tableExists(db *sql.DB, name string) bool {
	var n int
	_ = db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
	return n > 0
}

// cursorItemKeys are ItemTable entries that hold conversation text.
var cursorItemKeys = []string{
	"aiService.prompts",
	"aiService.generations",
	"workbench.panel.aichat.view.aichat.chatdata",
	"composer.composerData",
	"interactive.sessions",
	"memento/interactive-session",
}

func cursorStateDB(path string, h *Header, emit Emit) error {
	db, cleanup, err := openSQLiteRO(path)
	defer cleanup()
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	var p fastjson.Parser
	if tableExists(db, "ItemTable") {
		for _, key := range cursorItemKeys {
			var val []byte
			if err := db.QueryRow(`SELECT value FROM ItemTable WHERE key=?`, key).Scan(&val); err != nil {
				continue
			}
			v, err := p.ParseBytes(val)
			if err != nil {
				continue
			}
			role := RoleOther
			switch key {
			case "aiService.prompts":
				role = RoleUser
			case "aiService.generations":
				role = RoleUser // textDescription is the prompt that was sent
			}
			emitAll(v, Doc{Project: h.Project, Session: h.Session}, role, emit)
		}
	}
	if !tableExists(db, "cursorDiskKV") {
		return nil
	}
	rows, err := db.Query(`SELECT key, value FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' OR key LIKE 'composerData:%' OR key LIKE 'messageRequestContext:%' OR key LIKE 'agentKv:%'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var val []byte
		if err := rows.Scan(&key, &val); err != nil {
			return err
		}
		v, err := p.ParseBytes(val)
		if err != nil {
			// Not JSON (some agentKv blobs are binary): scan as text.
			if !isBinary(val) {
				emit(&Doc{Text: val, Role: RoleOther, Project: h.Project, Session: cursorSession(key)})
			}
			continue
		}
		base := Doc{Project: h.Project, Session: cursorSession(key)}
		switch {
		case strings.HasPrefix(key, "bubbleId:"):
			cursorBubble(v, base, emit)
		case strings.HasPrefix(key, "composerData:"):
			base.Time = timeOf(v.Get("createdAt"))
			for _, b := range v.GetArray("conversation") {
				cursorBubble(b, base, emit)
			}
			emitString(v.Get("text"), base, RoleUser, emit)
			emitAll(v.Get("originalFileStates"), base, RoleFileRead, emit)
			emitAll(v.Get("codeBlockData"), base, RoleToolInput, emit)
			emitAll(v.Get("context"), base, RoleSystem, emit)
		case strings.HasPrefix(key, "messageRequestContext:"):
			emitAll(v, base, RoleSystem, emit)
		default:
			emitAll(v, base, RoleOther, emit)
		}
	}
	return rows.Err()
}

func cursorSession(key string) string {
	parts := strings.SplitN(key, ":", 3)
	if len(parts) >= 2 {
		return parts[1]
	}
	return key
}

// cursorBubble handles one chat message ("bubble"). type 1 = user, 2 = AI.
func cursorBubble(b *fastjson.Value, base Doc, emit Emit) {
	if t := timeOf(b.Get("createdAt")); !t.IsZero() {
		base.Time = t
	}
	if wd := str(b, "workspaceProjectDir"); wd != "" {
		base.Project = wd
	}
	role := RoleAssistant
	if b.GetInt("type") == 1 {
		role = RoleUser
	}
	o, err := b.Object()
	if err != nil {
		return
	}
	o.Visit(func(k []byte, v *fastjson.Value) {
		switch string(k) {
		case "richText", "_v", "createdAt", "type", "workspaceProjectDir", "workspaceUris",
			"modelInfo", "tokenCount", "capabilities", "capabilityStatuses", "supportedTools", "unifiedMode":
			// duplicates of "text" or metadata
		case "text", "thinking", "allThinkingBlocks", "todos":
			emitAll(v, base, role, emit)
		case "toolFormerData":
			emitAll(v.Get("rawArgs"), base, RoleToolInput, emit)
			emitAll(v.Get("params"), base, RoleToolInput, emit)
			emitAll(v.Get("result"), base, RoleToolOutput, emit)
		case "toolResults", "consoleLogs", "interpreterResults", "aiWebSearchResults", "lints",
			"approximateLintErrors", "multiFileLinterErrors":
			emitAll(v, base, RoleToolOutput, emit)
		case "attachedCodeChunks", "codebaseContextChunks", "relevantFiles", "recentlyViewedFiles",
			"fileDiffTrajectories", "attachedFileCodeChunksMetadataOnly", "gitDiffs", "diffHistories":
			emitAll(v, base, RoleFileRead, emit)
		case "suggestedCodeBlocks", "assistantSuggestedDiffs", "codeBlocks":
			emitAll(v, base, RoleToolInput, emit)
		default:
			emitAll(v, base, RoleSystem, emit)
		}
	})
}

// cursorAgentStore scans the cursor-agent CLI's store.db. Its blobs are a mix
// of JSON and protobuf; both are scanned as text.
func cursorAgentStore(path string, h *Header, emit Emit) error {
	db, cleanup, err := openSQLiteRO(path)
	defer cleanup()
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	if !tableExists(db, "blobs") {
		return nil
	}
	rows, err := db.Query(`SELECT data FROM blobs`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var p fastjson.Parser
	for rows.Next() {
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return err
		}
		base := Doc{Project: h.Project, Session: h.Session}
		if v, err := p.ParseBytes(data); err == nil {
			role := RoleOther
			switch str(v, "role") {
			case "user":
				role = RoleUser
			case "assistant":
				role = RoleAssistant
			case "tool":
				role = RoleToolOutput
			}
			emitAll(v, base, role, emit)
			continue
		}
		emitPrintable(data, base, emit)
	}
	return rows.Err()
}

// emitPrintable emits the printable runs of a binary blob (e.g. protobuf).
func emitPrintable(data []byte, base Doc, emit Emit) {
	start := -1
	flush := func(end int) {
		if start >= 0 && end-start >= 16 {
			d := base
			d.Text = data[start:end]
			d.Role = RoleOther
			emit(&d)
		}
		start = -1
	}
	for i, c := range data {
		if c >= 0x20 && c < 0x7f || c == '\n' || c == '\t' || c >= 0x80 {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(data))
}
