// Package detect finds secrets and (optionally) PII in text.
//
// The rule set is gitleaks' default configuration plus secretrail's own
// rules. Matching is gated by an Aho-Corasick keyword pre-filter: a rule's
// regular expression only runs when one of its keywords occurs, and in long
// texts only in windows around those keyword hits.
package detect

import (
	"bytes"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/RehmanaliMomin/secretrail/internal/rules"
)

// Options configure which rules are active.
type Options struct {
	// PII enables the opt-in PII rules (payment cards, IBANs).
	PII bool
	// NoGeneric disables the low-confidence generic-api-key rule.
	NoGeneric bool
	// Disable lists rule IDs to skip.
	Disable []string
	// Only, if set, restricts detection to these rule IDs.
	Only []string
}

// Detector is safe for concurrent use; per-goroutine state lives in Scratch.
type Detector struct {
	Rules   []*Rule
	ac      *acMachine
	kwRules [][]int // keyword id -> rule indices
	always  []int   // rules without keywords: run on every text
	global  []*allowlist
}

// Match is one detected secret inside a text.
type Match struct {
	Rule *Rule
	// Start and End are byte offsets of the secret inside the scanned text.
	Start, End int
	Secret     string
	Entropy    float64
}

// New builds a detector from the embedded rule sets.
func New(opts Options) (*Detector, error) {
	glRules, glAllow, err := loadRules(rules.Gitleaks, "gitleaks")
	if err != nil {
		return nil, err
	}
	srRules, _, err := loadRules(rules.Secretrail, "secretrail")
	if err != nil {
		return nil, err
	}
	all := slices.Concat(glRules, srRules)
	if opts.PII {
		piiRules, _, err := loadRules(rules.PII, "secretrail")
		if err != nil {
			return nil, err
		}
		all = append(all, piiRules...)
	}
	known := map[string]bool{}
	for _, r := range all {
		known[r.ID] = true
	}
	for _, id := range append(slices.Clone(opts.Disable), opts.Only...) {
		if !known[id] {
			return nil, fmt.Errorf("unknown rule %q", id)
		}
	}
	var selected []*Rule
	for _, r := range all {
		if opts.NoGeneric && r.ID == "generic-api-key" {
			continue
		}
		if slices.Contains(opts.Disable, r.ID) {
			continue
		}
		if len(opts.Only) > 0 && !slices.Contains(opts.Only, r.ID) {
			continue
		}
		selected = append(selected, r)
	}
	return build(selected, glAllow), nil
}

func build(rs []*Rule, global []*allowlist) *Detector {
	d := &Detector{Rules: rs, global: global}
	kwIndex := map[string]int{}
	var kws []string
	for i, r := range rs {
		if len(r.keywords) == 0 {
			d.always = append(d.always, i)
			continue
		}
		for _, k := range r.keywords {
			k = strings.ToLower(k)
			id, ok := kwIndex[k]
			if !ok {
				id = len(kws)
				kwIndex[k] = id
				kws = append(kws, k)
				d.kwRules = append(d.kwRules, nil)
			}
			if !slices.Contains(d.kwRules[id], i) {
				d.kwRules[id] = append(d.kwRules[id], i)
			}
		}
	}
	d.ac = newACMachine(kws)
	return d
}

// Scratch holds reusable per-goroutine buffers.
type Scratch struct {
	gen    uint32
	mark   []uint32
	hits   [][]int
	active []int
	wins   [][2]int
	found  []Match
}

// NewScratch returns buffers for use with Detect by a single goroutine.
func (d *Detector) NewScratch() *Scratch {
	return &Scratch{mark: make([]uint32, len(d.Rules)), hits: make([][]int, len(d.Rules))}
}

// smallText is the size up to which a triggered rule scans the whole text.
// Larger texts are only scanned in windows around keyword hits.
const smallText = 4096

// windowBefore is how far before a keyword hit a window starts. Rules put
// keywords either at the start of the secret or after a short identifier
// prefix such as `[\w.-]{0,50}?`.
const windowBefore = 320

// Detect returns the secrets found in text, ordered by offset. The returned
// slice is only valid until the next call with the same Scratch.
func (d *Detector) Detect(text []byte, sc *Scratch) []Match {
	sc.gen++
	if sc.gen == 0 { // wrapped: reset marks
		clear(sc.mark)
		sc.gen = 1
	}
	sc.active = sc.active[:0]
	sc.found = sc.found[:0]
	windowed := len(text) > smallText

	if len(d.kwRules) > 0 {
		kwLen := d.ac.kwLen
		d.ac.scan(text, func(kw int32, end int) {
			for _, ri := range d.kwRules[kw] {
				if sc.mark[ri] != sc.gen {
					sc.mark[ri] = sc.gen
					sc.active = append(sc.active, ri)
					sc.hits[ri] = sc.hits[ri][:0]
				}
				if h := sc.hits[ri]; len(h) < maxHits {
					sc.hits[ri] = append(h, end<<8|min(kwLen[kw], 255))
				}
			}
		})
	}

	for _, ri := range sc.active {
		r := d.Rules[ri]
		switch {
		case r.assign:
			// "<keyword> <ident>? <op> <value>" rules: only keyword hits
			// followed by an assignment operator can match.
			sc.wins = assignWindows(sc.wins[:0], text, sc.hits[ri])
		case !windowed:
			d.findIn(r, text, 0, len(text), sc)
			continue
		default:
			sc.wins = mergeWindows(sc.wins[:0], text, sc.hits[ri], r.before, r.window)
		}
		for _, w := range sc.wins {
			d.findIn(r, text, w[0], w[1], sc)
		}
	}
	for _, ri := range d.always {
		d.findIn(d.Rules[ri], text, 0, len(text), sc)
	}
	sc.found = resolveOverlaps(sc.found)
	return sc.found
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '"' || c == '\''
}

// maxHits bounds the keyword hits remembered per rule and text.
const maxHits = 1 << 14

// assignOps are the characters that can start the assignment operator in
// gitleaks' `(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)` construct.
func isAssignOp(c byte) bool {
	return c == '=' || c == '>' || c == ':' || c == '|' || c == ',' || c == '?'
}

// isValueByte reports bytes that can be part of a credential value.
func isValueByte(c byte) bool {
	return isWordByte(c) || c == '.' || c == '-' || c == '+' || c == '/' || c == '='
}

// assignWindows returns scan windows for keyword hits that are followed,
// within the 20+3 characters the rules allow, by an assignment operator. This
// is a strict superset of what the rule regexes accept, so it is lossless, and
// it lets prose like "pass the auth token in a header" skip the regex.
func assignWindows(dst [][2]int, text []byte, hits []int) [][2]int {
	n := len(text)
	for _, h := range hits {
		end, klen := h>>8, h&0xff
		op := -1
		for k := end; k < min(n, end+24); k++ {
			c := text[k]
			if isAssignOp(c) {
				op = k
				break
			}
			if !(isWordByte(c) || c == ' ' || c == '\t' || c == '.' || c == '-' || c == '\n' || c == '\r' || c == '\f' || c == '\v' || c == '"' || c == '\'') {
				break
			}
		}
		if op < 0 {
			continue
		}
		lo := max(0, end-klen-51)
		for k := 0; lo > 0 && k < 64 && (isWordByte(text[lo-1]) || text[lo-1] == '.' || text[lo-1] == '-'); k++ {
			lo--
		}
		hi := min(n, op+170)
		for k := 0; hi < n && k < 4096 && isValueByte(text[hi]); k++ {
			hi++
		}
		hi = min(n, hi+2)
		if len(dst) > 0 && lo <= dst[len(dst)-1][1] {
			dst[len(dst)-1][1] = max(dst[len(dst)-1][1], hi)
			continue
		}
		dst = append(dst, [2]int{lo, hi})
	}
	return dst
}

// mergeWindows turns keyword hit offsets into disjoint scan windows. Window
// edges are moved off word characters so that anchors like \b and $ behave as
// they would on the full text.
func mergeWindows(dst [][2]int, text []byte, hits []int, before, after int) [][2]int {
	n := len(text)
	for _, h := range hits {
		h >>= 8
		lo := max(0, h-before)
		for k := 0; lo > 0 && k < 256 && isWordByte(text[lo-1]); k++ {
			lo--
		}
		hi := min(n, h+after)
		for k := 0; hi < n && k < 4096 && !isSpaceByte(text[hi]); k++ {
			hi++
		}
		if len(dst) > 0 && lo <= dst[len(dst)-1][1] {
			dst[len(dst)-1][1] = max(dst[len(dst)-1][1], hi)
			continue
		}
		dst = append(dst, [2]int{lo, hi})
	}
	return dst
}

func (d *Detector) findIn(r *Rule, text []byte, lo, hi int, sc *Scratch) {
	seg := text[lo:hi]
	for _, loc := range r.re.FindAllSubmatchIndex(seg, -1) {
		ms, me := loc[0], loc[1]
		s, e := -1, -1
		if g := r.secretGroup; g > 0 && 2*g+1 < len(loc) && loc[2*g] >= 0 {
			s, e = loc[2*g], loc[2*g+1]
		} else {
			for g := 1; 2*g+1 < len(loc); g++ {
				if loc[2*g] >= 0 && loc[2*g+1] > loc[2*g] {
					s, e = loc[2*g], loc[2*g+1]
					break
				}
			}
		}
		if s < 0 {
			s, e = ms, me
			for s < e && seg[s] == '\n' {
				s++
			}
			for e > s && seg[e-1] == '\n' {
				e--
			}
		}
		if e <= s {
			continue
		}
		secret := string(seg[s:e])
		ent := ShannonEntropy(secret)
		if r.entropy != 0 && ent <= r.entropy {
			continue
		}
		if r.validate != nil && !r.validate(secret) {
			continue
		}
		if r.Category == CategorySecret && IsPlaceholder(secret) {
			continue
		}
		if r.Generic() && !genericPlausible(secret) {
			continue
		}
		if len(d.global) > 0 || len(r.allow) > 0 {
			match := string(seg[ms:me])
			line := lineAround(text, lo+ms, lo+me)
			if anyAllowed(d.global, secret, match, line) || anyAllowed(r.allow, secret, match, line) {
				continue
			}
		}
		sc.found = append(sc.found, Match{Rule: r, Start: lo + s, End: lo + e, Secret: secret, Entropy: ent})
	}
}

func anyAllowed(as []*allowlist, secret, match, line string) bool {
	for _, a := range as {
		if a.allowed(secret, match, line) {
			return true
		}
	}
	return false
}

func lineAround(text []byte, s, e int) string {
	ls := bytes.LastIndexByte(text[max(0, s-512):s], '\n')
	if ls < 0 {
		ls = max(0, s-512)
	} else {
		ls += max(0, s-512) + 1
	}
	le := bytes.IndexByte(text[e:min(len(text), e+512)], '\n')
	if le < 0 {
		le = min(len(text), e+512)
	} else {
		le += e
	}
	return string(text[ls:le])
}

// resolveOverlaps keeps, for any set of overlapping matches, the one from the
// most specific rule (then the longest), and returns matches sorted by offset.
func resolveOverlaps(ms []Match) []Match {
	if len(ms) < 2 {
		return ms
	}
	slices.SortStableFunc(ms, func(a, b Match) int {
		if a.Rule.Priority != b.Rule.Priority {
			return b.Rule.Priority - a.Rule.Priority
		}
		if a.Rule.Severity != b.Rule.Severity {
			return int(b.Rule.Severity) - int(a.Rule.Severity)
		}
		return (b.End - b.Start) - (a.End - a.Start)
	})
	kept := ms[:0:0]
	for _, m := range ms {
		overlap := false
		for _, k := range kept {
			if m.Start < k.End && k.Start < m.End {
				overlap = true
				break
			}
		}
		if !overlap {
			kept = append(kept, m)
		}
	}
	slices.SortFunc(kept, func(a, b Match) int { return a.Start - b.Start })
	return kept
}

// ShannonEntropy returns the Shannon entropy (bits per symbol) of s.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

var placeholderRe = regexp.MustCompile(`(?i)example|sample|placeholder|dummy|redacted|your[_\-]?(?:api|secret|token|key|pass|own)|x{5,}|\*{4,}|•|…|\.\.\.|<[^>]{1,40}>|\$\{|\{\{|changeme|change[_\-]me|["']\s*\+\s*[\w(]|replace[_\-]?me|insert[_\-]?your|0123456789|1234567890|abcdefghij|qwertyuiop`)

// IsPlaceholder reports whether a candidate secret is obviously a
// documentation value, template variable or already-redacted string.
func IsPlaceholder(s string) bool {
	return (len(s) <= 128 && (hasRun(s, 8) || hasSequence(s, 6))) || placeholderRe.MatchString(s)
}

// hasSequence reports whether s contains n consecutive ascending or
// descending characters such as "abcdef" or "654321".
func hasSequence(s string, n int) bool {
	up, down := 1, 1
	for i := 1; i < len(s); i++ {
		a, b := lower(s[i-1]), lower(s[i])
		if b == a+1 && isWordByte(a) {
			up++
		} else {
			up = 1
		}
		if a == b+1 && isWordByte(a) {
			down++
		} else {
			down = 1
		}
		if up >= n || down >= n {
			return true
		}
	}
	return false
}

// hasRun reports whether s contains the same byte n or more times in a row.
func hasRun(s string, n int) bool {
	run := 1
	for i := 1; i < len(s); i++ {
		if s[i] == s[i-1] {
			run++
			if run >= n {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

// genericPlausible applies extra precision filters for the generic rule:
// real tokens mix letters and digits and are not file names or code
// identifiers such as "testRSA2048PrivateKey" or "ed25519.PrivateKey".
func genericPlausible(s string) bool {
	var letters, digits int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		}
	}
	if letters == 0 || digits == 0 {
		return false
	}
	if identSuffixRe.MatchString(s) {
		return false
	}
	// File name (x.yaml) or dotted identifier (pkg.Type, obj.field).
	if i := strings.LastIndexByte(s, '.'); i > 0 {
		last := s[i+1:]
		if last != "" && isAlpha(last) && (len(last) <= 6 || qualifiedRe.MatchString(s)) {
			return false
		}
	}
	return true
}

// identSuffixRe matches values that end like a variable name rather than a
// random token (the chance of a random token ending in "Key" is ~1 in 240k).
var identSuffixRe = regexp.MustCompile(`(?i)(?:key|keys|token|tokens|secret|secrets|password|passwd|name|names|path|file|config|header|value|string|bytes)$`)

// qualifiedRe matches dotted code identifiers like "ed25519.PrivateKey".
var qualifiedRe = regexp.MustCompile(`^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$`)

func isAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if c < 'a' || c > 'z' {
			return false
		}
	}
	return true
}
