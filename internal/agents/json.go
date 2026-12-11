package agents

import (
	"bytes"
	"os"
	"strconv"
	"time"

	"github.com/valyala/fastjson"
)

// skipKeys are object keys whose string values are never worth scanning:
// identifiers, opaque signatures and encrypted blobs. Skipping them is both
// faster and removes a large class of false positives.
var skipKeys = map[string]bool{
	"signature":                             true, // Claude thinking-block signatures
	"thoughtSignature":                      true,
	"encrypted_content":                     true, // Codex reasoning
	"speculativeSummarizationEncryptionKey": true, // Cursor's own key
	"uuid":                                  true,
	"parentUuid":                            true,
	"leafUuid":                              true,
	"promptId":                              true,
	"requestId":                             true,
	"messageId":                             true,
	"sessionId":                             true,
	"session_id":                            true,
	"tool_use_id":                           true,
	"toolUseID":                             true,
	"call_id":                               true,
	"toolCallId":                            true,
	"parentId":                              true,
	"bubbleId":                              true,
	"composerId":                            true,
	"checkpointId":                          true,
	"projectHash":                           true,
	"contentHash":                           true,
	"requestDigest":                         true,
	"shapeHash":                             true,
	"hash":                                  true,
	"sha":                                   true,
	"etag":                                  true,
	"traceId":                               true,
	"runId":                                 true,
	"responseId":                            true,
}

// walk calls fn for every string value under v, depth-first, skipping
// identifier/signature keys and binary blobs.
func walk(v *fastjson.Value, fn func(s []byte)) {
	if v == nil {
		return
	}
	switch v.Type() {
	case fastjson.TypeString:
		b := v.GetStringBytes()
		if len(b) > 0 && !isBlob(b) {
			fn(b)
		}
	case fastjson.TypeArray:
		for _, e := range v.GetArray() {
			walk(e, fn)
		}
	case fastjson.TypeObject:
		o, _ := v.Object()
		o.Visit(func(k []byte, e *fastjson.Value) {
			if skipKeys[string(k)] {
				return
			}
			walk(e, fn)
		})
	}
}

// emitAll emits every string under v as a document with the given role.
func emitAll(v *fastjson.Value, base Doc, role Role, emit Emit) {
	walk(v, func(s []byte) {
		d := base
		d.Text = s
		d.Role = role
		emit(&d)
	})
}

// emitString emits a single string value.
func emitString(v *fastjson.Value, base Doc, role Role, emit Emit) {
	if v == nil || v.Type() != fastjson.TypeString {
		emitAll(v, base, role, emit)
		return
	}
	b := v.GetStringBytes()
	if len(b) == 0 || isBlob(b) {
		return
	}
	d := base
	d.Text = b
	d.Role = role
	emit(&d)
}

// isBlob reports whether b is an inline binary payload (base64 image, data
// URL). Credentials are never kilobytes of unbroken base64.
func isBlob(b []byte) bool {
	if len(b) < 2048 {
		return false
	}
	if bytes.HasPrefix(b, []byte("data:")) {
		if i := bytes.Index(b[:min(len(b), 128)], []byte(";base64,")); i > 0 {
			b = b[i+8:]
		}
	}
	probe := b[:min(len(b), 4096)]
	for _, c := range probe {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// str returns the string at keys, or "".
func str(v *fastjson.Value, keys ...string) string {
	return string(v.GetStringBytes(keys...))
}

// timeOf parses an RFC 3339 string or a Unix timestamp in seconds or
// milliseconds.
func timeOf(v *fastjson.Value) time.Time {
	if v == nil {
		return time.Time{}
	}
	switch v.Type() {
	case fastjson.TypeString:
		s := string(v.GetStringBytes())
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t
		}
		if n, err := strconv.ParseFloat(s, 64); err == nil {
			return unixAuto(n)
		}
	case fastjson.TypeNumber:
		return unixAuto(v.GetFloat64())
	}
	return time.Time{}
}

func unixAuto(n float64) time.Time {
	switch {
	case n <= 0:
		return time.Time{}
	case n > 1e14: // microseconds
		return time.UnixMicro(int64(n))
	case n > 1e11: // milliseconds
		return time.UnixMilli(int64(n))
	}
	return time.Unix(int64(n), 0)
}

// parseJSONFile parses a whole JSON file.
func parseJSONFile(path string) (*fastjson.Value, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p fastjson.Parser
	return p.ParseBytes(data)
}

// firstRecords parses up to n leading JSONL records of a file (reading at
// most limit bytes) and calls fn on each until it returns false.
func firstRecords(path string, n int, limit int64, fn func(v *fastjson.Value) bool) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	buf := make([]byte, limit)
	m, _ := f.Read(buf)
	buf = buf[:m]
	var p fastjson.Parser
	for i := 0; i < n && len(buf) > 0; i++ {
		line := buf
		if j := bytes.IndexByte(buf, '\n'); j >= 0 {
			line, buf = buf[:j], buf[j+1:]
		} else {
			buf = nil
		}
		v, err := p.ParseBytes(line)
		if err != nil {
			continue
		}
		if !fn(v) {
			return
		}
	}
}

// genericLine scans every string in a JSONL record.
func genericLine(v *fastjson.Value, h *Header, emit Emit) {
	emitAll(v, Doc{Project: h.Project, Session: h.Session, Time: timeOf(v.Get("timestamp"))}, RoleOther, emit)
}

// genericJSON scans every string in a JSON document.
func genericJSON(role Role) WholeFunc {
	return func(path string, h *Header, emit Emit) error {
		v, err := parseJSONFile(path)
		if err != nil {
			return err
		}
		emitAll(v, Doc{Project: h.Project, Session: h.Session}, role, emit)
		return nil
	}
}

// plainText scans a whole file as one document, line-numbered.
func plainText(role Role) WholeFunc {
	return func(path string, h *Header, emit Emit) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if isBinary(data) {
			return nil
		}
		emitLines(data, Doc{Project: h.Project, Session: h.Session, Role: role}, emit)
		return nil
	}
}

// emitLines emits text in blocks of lines so that each finding carries a
// meaningful line number while keeping the number of documents small.
func emitLines(data []byte, base Doc, emit Emit) {
	line := 1
	for len(data) > 0 {
		end := min(len(data), 64<<10)
		if end < len(data) {
			if j := bytes.LastIndexByte(data[:end], '\n'); j > 0 {
				end = j + 1
			}
		}
		d := base
		d.Text = data[:end]
		d.Line = line
		d.RawLines = true
		emit(&d)
		line += bytes.Count(data[:end], []byte{'\n'})
		data = data[end:]
	}
}

func isBinary(b []byte) bool {
	return bytes.IndexByte(b[:min(len(b), 8000)], 0) >= 0
}
