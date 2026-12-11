// Package scan runs detection over agent transcripts in parallel and
// aggregates the results by secret fingerprint.
package scan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"os"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RehmanaliMomin/secretrail/internal/agents"
	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/valyala/fastjson"
)

// Config controls a scan.
type Config struct {
	Detector *detect.Detector
	Workers  int
	// Since drops occurrences older than this time (zero = keep all).
	Since time.Time
	// ContextRadius is the number of bytes of context on each side of a
	// finding (0 disables context snippets).
	ContextRadius int
	// MaxLocations caps the example locations kept per finding.
	MaxLocations int
	// Progress, if set, is called periodically with bytes processed.
	Progress func(done, total int64)
	// Collect, if set, receives every raw match. It is used by `redact`
	// and is called concurrently. Never set it for reporting.
	Collect func(t *agents.Target, m detect.Match)
}

// Occurrence is one place a secret was seen.
type Occurrence struct {
	Agent   string      `json:"agent"`
	Project string      `json:"project,omitempty"`
	Session string      `json:"session,omitempty"`
	File    string      `json:"file"`
	Line    int         `json:"line,omitempty"`
	Role    agents.Role `json:"role"`
	Time    time.Time   `json:"time,omitzero"`
	Context string      `json:"context,omitempty"`
}

// Finding is a unique secret (by fingerprint) and everywhere it was seen.
type Finding struct {
	Fingerprint  string              `json:"fingerprint"`
	RuleID       string              `json:"rule"`
	Description  string              `json:"description"`
	Category     string              `json:"category"`
	Severity     detect.Severity     `json:"-"`
	SeverityName string              `json:"severity"`
	Generic      bool                `json:"generic"`
	Masked       string              `json:"masked"`
	Count        int                 `json:"occurrences"`
	FirstSeen    time.Time           `json:"first_seen,omitzero"`
	LastSeen     time.Time           `json:"last_seen,omitzero"`
	Agents       []string            `json:"agents"`
	Projects     []string            `json:"projects"`
	Sessions     int                 `json:"sessions"`
	Roles        map[agents.Role]int `json:"roles"`
	Locations    []Occurrence        `json:"locations"`

	priority int
	agents   map[string]bool
	projects map[string]bool
	sessions map[string]bool
	seen     map[locKey]bool
}

type locKey struct {
	file string
	line int
}

// AgentStats summarises what was scanned for one agent.
type AgentStats struct {
	Agent    string `json:"agent"`
	Files    int    `json:"files"`
	Bytes    int64  `json:"bytes"`
	Sessions int    `json:"sessions"`
	Findings int    `json:"unique_findings"`

	sessions map[string]bool
}

// Result is the outcome of a scan.
type Result struct {
	Findings []*Finding    `json:"findings"`
	Agents   []*AgentStats `json:"agents"`
	Files    int           `json:"files"`
	Bytes    int64         `json:"bytes"`
	Records  int64         `json:"records"`
	Duration time.Duration `json:"-"`
	Errors   []string      `json:"errors,omitempty"`
}

const chunkSize = 4 << 20

type job struct {
	t         *agents.Target
	data      []byte // JSONL chunk of complete lines (nil for whole-file jobs)
	firstLine int
	buf       *[]byte
}

type engine struct {
	cfg   Config
	pool  sync.Pool
	cache *resultCache
	seed  maphash.Seed

	done    atomic.Int64
	records atomic.Int64

	mu   sync.Mutex
	errs []string
}

// Run scans the targets and returns aggregated findings.
func Run(ctx context.Context, cfg Config, targets []*agents.Target) (*Result, error) {
	if cfg.Detector == nil {
		return nil, errors.New("scan: no detector")
	}
	if cfg.Workers <= 0 {
		cfg.Workers = runtime.GOMAXPROCS(0)
	}
	if cfg.MaxLocations <= 0 {
		cfg.MaxLocations = 20
	}
	start := time.Now()
	e := &engine{cfg: cfg, cache: newResultCache(), seed: maphash.MakeSeed()}
	e.pool.New = func() any { b := make([]byte, 0, chunkSize); return &b }

	// Skip files that cannot contain anything newer than Since.
	var total int64
	var work []*agents.Target
	for _, t := range targets {
		if !cfg.Since.IsZero() && t.ModTime.Before(cfg.Since) {
			continue
		}
		work = append(work, t)
		total += t.Size
	}
	// Largest first so the long tail is short.
	sort.SliceStable(work, func(i, j int) bool { return work[i].Size > work[j].Size })

	jobs := make(chan job, cfg.Workers*2)
	workers := make([]*worker, cfg.Workers)
	var wg sync.WaitGroup
	for i := range workers {
		w := e.newWorker()
		workers[i] = w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				w.run(j)
				if j.buf != nil {
					*j.buf = (*j.buf)[:0]
					e.pool.Put(j.buf)
				}
			}
		}()
	}

	var stopProgress chan struct{}
	var progressDone sync.WaitGroup
	if cfg.Progress != nil {
		stopProgress = make(chan struct{})
		progressDone.Add(1)
		go func() {
			defer progressDone.Done()
			tk := time.NewTicker(100 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-tk.C:
					cfg.Progress(e.done.Load(), total)
				case <-stopProgress:
					cfg.Progress(total, total)
					return
				}
			}
		}()
	}

	// Producers: read files and split JSONL into chunks of whole lines.
	tq := make(chan *agents.Target)
	var pwg sync.WaitGroup
	for range min(4, cfg.Workers) {
		pwg.Add(1)
		go func() {
			defer pwg.Done()
			for t := range tq {
				if ctx.Err() != nil {
					continue
				}
				if t.Line != nil {
					if err := e.produceJSONL(ctx, t, jobs); err != nil {
						e.errorf("%s: %v", t.Path, err)
					}
				} else {
					jobs <- job{t: t}
				}
			}
		}()
	}
	for _, t := range work {
		tq <- t
	}
	close(tq)
	pwg.Wait()
	close(jobs)
	wg.Wait()
	if stopProgress != nil {
		close(stopProgress)
		progressDone.Wait()
	}

	res := e.merge(workers, work)
	res.Duration = time.Since(start)
	res.Records = e.records.Load()
	res.Errors = e.errs
	return res, ctx.Err()
}

func (e *engine) errorf(format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.errs) < 100 {
		e.errs = append(e.errs, fmt.Sprintf(format, args...))
	}
}

func (e *engine) produceJSONL(ctx context.Context, t *agents.Target, jobs chan<- job) error {
	f, err := os.Open(t.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	line := 1
	var carry []byte
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		bp := e.pool.Get().(*[]byte)
		buf := (*bp)[:0]
		buf = append(buf, carry...)
		if cap(buf)-len(buf) < chunkSize/2 {
			nb := make([]byte, len(buf), max(2*cap(buf), len(buf)+chunkSize))
			copy(nb, buf)
			buf = nb
		}
		n, rerr := io.ReadFull(f, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		eof := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !eof {
			return rerr
		}
		cut := len(buf)
		if !eof {
			i := bytes.LastIndexByte(buf, '\n')
			if i < 0 {
				// A single line longer than the buffer: keep accumulating.
				carry = buf
				continue
			}
			cut = i + 1
		}
		carry = append(carry[:0:0], buf[cut:]...)
		chunk := buf[:cut]
		*bp = buf
		if len(chunk) > 0 {
			jobs <- job{t: t, data: chunk, firstLine: line, buf: bp}
			line += bytes.Count(chunk, []byte{'\n'})
		} else {
			e.pool.Put(bp)
		}
		if eof {
			return nil
		}
	}
}

// worker owns its parser, detector scratch space and partial aggregate.
type worker struct {
	e       *engine
	parser  fastjson.Parser
	scratch *detect.Scratch
	agg     map[string]*Finding

	// current location, set before each emit
	t    *agents.Target
	line int
	emit agents.Emit
}

func (e *engine) newWorker() *worker {
	w := &worker{e: e, scratch: e.cfg.Detector.NewScratch(), agg: map[string]*Finding{}}
	w.emit = w.onDoc
	return w
}

func (w *worker) run(j job) {
	w.t = j.t
	if j.data == nil {
		h := j.t.Header
		w.line = 0
		if err := j.t.Whole(j.t.Path, &h, w.emit); err != nil {
			w.e.errorf("%s: %v", j.t.Path, err)
		}
		w.e.done.Add(j.t.Size)
		w.e.records.Add(1)
		return
	}
	data := j.data
	line := j.firstLine
	var records int64
	for len(data) > 0 {
		var l []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			l, data = data[:i], data[i+1:]
		} else {
			l, data = data, nil
		}
		w.line = line
		line++
		l = bytes.TrimSpace(l)
		if len(l) == 0 {
			continue
		}
		records++
		h := j.t.Header
		v, err := w.parser.ParseBytes(l)
		if err != nil {
			// Truncated or non-JSON line: scan it as raw text.
			w.onDoc(&agents.Doc{Text: l, Role: agents.RoleOther, Project: h.Project, Session: h.Session})
			continue
		}
		j.t.Line(v, &h, w.emit)
	}
	w.e.records.Add(records)
	w.e.done.Add(int64(len(j.data)))
}

// minCached is the smallest text whose detection result is cached. Agents
// store the same tool output several times (message, tool result, request
// log), so large strings are scanned once.
const minCached = 512

func (w *worker) onDoc(d *agents.Doc) {
	if len(d.Text) < 8 {
		return
	}
	line := w.line
	if d.Line > 0 {
		line = d.Line
	}
	ts := d.Time
	if !w.e.cfg.Since.IsZero() {
		at := ts
		if at.IsZero() {
			at = w.t.ModTime
		}
		if at.Before(w.e.cfg.Since) {
			return
		}
	}

	var hits []cachedMatch
	var key uint64
	cacheable := len(d.Text) >= minCached && w.e.cfg.Collect == nil
	if cacheable {
		key = maphash.Bytes(w.e.seed, d.Text)
		if c, ok := w.e.cache.get(key); ok {
			hits = c
			goto record
		}
	}
	{
		ms := w.e.cfg.Detector.Detect(d.Text, w.scratch)
		if w.e.cfg.Collect != nil {
			for _, m := range ms {
				w.e.cfg.Collect(w.t, m)
			}
		}
		hits = make([]cachedMatch, 0, len(ms))
		for _, m := range ms {
			masked := detect.Mask(m.Secret, m.Rule.Category)
			cm := cachedMatch{rule: m.Rule, fp: detect.Fingerprint(m.Secret), masked: masked, offset: m.Start}
			if w.e.cfg.ContextRadius > 0 {
				cm.context = detect.Context(d.Text, m.Start, m.End, masked, w.e.cfg.ContextRadius)
			}
			hits = append(hits, cm)
		}
		if cacheable {
			w.e.cache.put(key, hits)
		}
	}
record:
	for _, h := range hits {
		l := line
		if d.RawLines {
			l += bytes.Count(d.Text[:h.offset], []byte{'\n'})
		}
		w.record(h, d, l, ts)
	}
}

type cachedMatch struct {
	rule    *detect.Rule
	fp      string
	masked  string
	context string
	offset  int
}

func (w *worker) record(h cachedMatch, d *agents.Doc, line int, ts time.Time) {
	f := w.agg[h.fp]
	if f == nil {
		f = &Finding{
			Fingerprint: h.fp,
			RuleID:      h.rule.ID,
			Description: h.rule.Description,
			Category:    h.rule.Category,
			Severity:    h.rule.Severity,
			Generic:     h.rule.Generic(),
			Masked:      h.masked,
			Roles:       map[agents.Role]int{},
			agents:      map[string]bool{},
			projects:    map[string]bool{},
			sessions:    map[string]bool{},
			seen:        map[locKey]bool{},
		}
		w.agg[h.fp] = f
		f.priority = h.rule.Priority
	} else if better(h.rule.Priority, h.rule.Severity, f) {
		// The same value matched a more specific rule elsewhere.
		f.RuleID, f.Description, f.Severity, f.Generic, f.priority = h.rule.ID, h.rule.Description, h.rule.Severity, h.rule.Generic(), h.rule.Priority
		f.Masked = h.masked
	}
	lk := locKey{w.t.Path, line}
	if f.seen[lk] {
		return
	}
	f.seen[lk] = true
	f.Count++
	f.Roles[d.Role]++
	f.agents[w.t.Agent] = true
	if d.Project != "" {
		f.projects[d.Project] = true
	}
	if d.Role != agents.RoleConfig {
		f.sessions[w.t.Agent+"\x00"+d.Session] = true
	}
	if !ts.IsZero() {
		if f.FirstSeen.IsZero() || ts.Before(f.FirstSeen) {
			f.FirstSeen = ts
		}
		if ts.After(f.LastSeen) {
			f.LastSeen = ts
		}
	}
	occ := Occurrence{Agent: w.t.Agent, Project: d.Project, Session: d.Session, File: w.t.Path, Line: line, Role: d.Role, Time: ts, Context: h.context}
	f.Locations = append(f.Locations, occ)
	if len(f.Locations) > 4*w.e.cfg.MaxLocations {
		trimLocations(f, w.e.cfg.MaxLocations)
	}
}

// better reports whether a rule with priority p and severity s should name a
// finding instead of the rule currently naming it.
func better(p int, s detect.Severity, f *Finding) bool {
	if p != f.priority {
		return p > f.priority
	}
	return s > f.Severity
}

// trimLocations keeps the n earliest locations.
func trimLocations(f *Finding, n int) {
	sort.SliceStable(f.Locations, func(i, j int) bool {
		a, b := f.Locations[i].Time, f.Locations[j].Time
		if a.IsZero() != b.IsZero() {
			return b.IsZero() // undated (settings files) last
		}
		return a.Before(b)
	})
	if len(f.Locations) > n {
		f.Locations = f.Locations[:n]
	}
}

func (e *engine) merge(workers []*worker, targets []*agents.Target) *Result {
	all := map[string]*Finding{}
	for _, w := range workers {
		for fp, f := range w.agg {
			g := all[fp]
			if g == nil {
				all[fp] = f
				continue
			}
			if better(f.priority, f.Severity, g) {
				g.RuleID, g.Description, g.Severity, g.Generic, g.Masked, g.priority = f.RuleID, f.Description, f.Severity, f.Generic, f.Masked, f.priority
			}
			for k := range f.seen {
				if !g.seen[k] {
					g.seen[k] = true
					g.Count++
				}
			}
			for r, n := range f.Roles {
				g.Roles[r] += n
			}
			for k := range f.agents {
				g.agents[k] = true
			}
			for k := range f.projects {
				g.projects[k] = true
			}
			for k := range f.sessions {
				g.sessions[k] = true
			}
			if !f.FirstSeen.IsZero() && (g.FirstSeen.IsZero() || f.FirstSeen.Before(g.FirstSeen)) {
				g.FirstSeen = f.FirstSeen
			}
			if f.LastSeen.After(g.LastSeen) {
				g.LastSeen = f.LastSeen
			}
			g.Locations = append(g.Locations, f.Locations...)
		}
	}

	stats := map[string]*AgentStats{}
	res := &Result{}
	for _, t := range targets {
		s := stats[t.Agent]
		if s == nil {
			s = &AgentStats{Agent: t.Agent, sessions: map[string]bool{}}
			stats[t.Agent] = s
		}
		s.Files++
		s.Bytes += t.Size
		res.Files++
		res.Bytes += t.Size
		if t.Header.Session != "" && t.Header.Session != "settings" {
			s.sessions[t.Header.Session] = true
		}
	}

	for _, f := range all {
		// Locations may hold duplicates from different workers' chunks.
		trimLocations(f, e.cfg.MaxLocations)
		for a := range f.agents {
			f.Agents = append(f.Agents, a)
			if s := stats[a]; s != nil {
				s.Findings++
			}
		}
		for p := range f.projects {
			f.Projects = append(f.Projects, p)
		}
		sort.Strings(f.Agents)
		sort.Strings(f.Projects)
		f.Sessions = len(f.sessions)
		f.SeverityName = f.Severity.String()
		res.Findings = append(res.Findings, f)
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.Generic != b.Generic {
			return !a.Generic
		}
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Fingerprint < b.Fingerprint
	})
	for _, s := range stats {
		s.Sessions = len(s.sessions)
		res.Agents = append(res.Agents, s)
	}
	sort.Slice(res.Agents, func(i, j int) bool { return res.Agents[i].Bytes > res.Agents[j].Bytes })
	return res
}

// SessionCount returns the number of distinct sessions with findings.
func (r *Result) SessionCount(filter func(*Finding) bool) int {
	s := map[string]bool{}
	for _, f := range r.Findings {
		if filter != nil && !filter(f) {
			continue
		}
		for k := range f.sessions {
			s[k] = true
		}
	}
	return len(s)
}

// resultCache memoises detection results for large repeated strings.
type resultCache struct {
	shards [64]struct {
		sync.RWMutex
		m map[uint64][]cachedMatch
	}
}

func newResultCache() *resultCache {
	c := &resultCache{}
	for i := range c.shards {
		c.shards[i].m = map[uint64][]cachedMatch{}
	}
	return c
}

func (c *resultCache) get(k uint64) ([]cachedMatch, bool) {
	s := &c.shards[k%64]
	s.RLock()
	v, ok := s.m[k]
	s.RUnlock()
	return v, ok
}

func (c *resultCache) put(k uint64, v []cachedMatch) {
	s := &c.shards[k%64]
	s.Lock()
	s.m[k] = v
	s.Unlock()
}
