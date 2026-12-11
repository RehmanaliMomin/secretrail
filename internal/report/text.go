// Package report renders scan results as terminal text, JSON, SARIF or a
// self-contained HTML page. Reports only ever contain masked values.
package report

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/RehmanaliMomin/secretrail/internal/agents"
	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/RehmanaliMomin/secretrail/internal/remediate"
	"github.com/RehmanaliMomin/secretrail/internal/scan"
)

// Meta describes the scan for report headers.
type Meta struct {
	Tool        string
	Version     string
	GeneratedAt time.Time
	Home        string
	PII         bool
}

// TextOptions controls the terminal report.
type TextOptions struct {
	Color bool
	// All lists every generic (low-confidence) finding instead of a summary.
	All bool
	// MaxFindings caps the detailed entries printed (0 = unlimited).
	MaxFindings int
}

type palette struct{ bold, dim, red, yellow, magenta, cyan, green, blue, reset string }

func newPalette(on bool) palette {
	if !on {
		return palette{}
	}
	return palette{
		bold: "\x1b[1m", dim: "\x1b[2m", red: "\x1b[31m", yellow: "\x1b[33m",
		magenta: "\x1b[35m", cyan: "\x1b[36m", green: "\x1b[32m", blue: "\x1b[34m", reset: "\x1b[0m",
	}
}

func (p palette) sev(s detect.Severity) string {
	switch s {
	case detect.Critical:
		return p.bold + p.red
	case detect.High:
		return p.red
	case detect.Medium:
		return p.yellow
	}
	return p.blue
}

// RoleLabel is the human-readable name of a transcript role.
func RoleLabel(r agents.Role) string {
	switch r {
	case agents.RoleUser:
		return "your prompt"
	case agents.RoleAssistant:
		return "model output"
	case agents.RoleToolInput:
		return "tool call"
	case agents.RoleToolOutput:
		return "tool output"
	case agents.RoleFileRead:
		return "file read"
	case agents.RoleSystem:
		return "injected context"
	case agents.RoleAPIRequest:
		return "request log"
	case agents.RoleConfig:
		return "settings file"
	}
	return "other"
}

func shortPath(p, home string) string {
	if home != "" && strings.HasPrefix(p, home+string(filepath.Separator)) {
		return "~" + p[len(home):]
	}
	return p
}

func roundDuration(d time.Duration) time.Duration {
	if d < time.Second {
		return d.Round(time.Millisecond)
	}
	return d.Round(10 * time.Millisecond)
}

// compactPath elides middle directories of long paths for the terminal:
// ~/.claude/projects/…/7d1e3c52-9a41-4f0e-8a6b-2f7c9d0e1a11.jsonl
func compactPath(p string, max int) string {
	if len(p) <= max {
		return p
	}
	sep := string(filepath.Separator)
	parts := strings.Split(p, sep)
	if len(parts) < 4 {
		return p
	}
	head := strings.Join(parts[:min(3, len(parts)-2)], sep)
	return head + sep + "…" + sep + parts[len(parts)-1]
}

func shortID(s string) string {
	if len(s) > 12 && !strings.ContainsAny(s, "/\\") {
		return s[:8]
	}
	return s
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func humanCount(n int) string {
	s := fmt.Sprint(n)
	if n < 10000 {
		return s
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%s %s", humanCount(n), one)
	}
	return fmt.Sprintf("%s %s", humanCount(n), many)
}

// Split separates high-confidence findings from generic ones.
func Split(fs []*scan.Finding) (specific, generic []*scan.Finding) {
	for _, f := range fs {
		if f.Generic {
			generic = append(generic, f)
		} else {
			specific = append(specific, f)
		}
	}
	return
}

// Text writes the human-readable report.
func Text(w io.Writer, res *scan.Result, meta Meta, opt TextOptions) {
	p := newPalette(opt.Color)
	specific, generic := Split(res.Findings)
	totalSessions := 0
	for _, a := range res.Agents {
		totalSessions += a.Sessions
	}
	rate := ""
	if s := res.Duration.Seconds(); s > 0.05 {
		rate = fmt.Sprintf(" (%s/s)", humanBytes(int64(float64(res.Bytes)/s)))
	}
	fmt.Fprintf(w, "\n%s%s %s%s  %s· scanned %s, %s, %s in %s%s%s\n\n",
		p.bold, meta.Tool, meta.Version, p.reset, p.dim,
		plural(len(res.Agents), "agent", "agents"), plural(totalSessions, "session", "sessions"),
		humanBytes(res.Bytes), roundDuration(res.Duration), rate, p.reset)

	// Per-agent table.
	fmt.Fprintf(w, "  %s%-14s %9s %7s %10s %9s%s\n", p.dim, "AGENT", "SESSIONS", "FILES", "SIZE", "FINDINGS", p.reset)
	for _, a := range res.Agents {
		fc := ""
		if a.Findings > 0 {
			fc = p.red
		}
		fmt.Fprintf(w, "  %-14s %9s %7s %10s %s%9s%s\n", agents.DisplayName(a.Agent), humanCount(a.Sessions), humanCount(a.Files), humanBytes(a.Bytes), fc, humanCount(a.Findings), p.reset)
	}
	if len(res.Agents) == 0 {
		fmt.Fprintf(w, "  %sno agent transcripts found (try `secretrail agents`)%s\n", p.dim, p.reset)
	}
	fmt.Fprintln(w)

	if len(specific) == 0 && len(generic) == 0 {
		fmt.Fprintf(w, "  %s✔ No secrets found.%s\n\n", p.green+p.bold, p.reset)
		return
	}

	// Headline.
	occ := 0
	bySev := map[detect.Severity]int{}
	pii := 0
	for _, f := range specific {
		occ += f.Count
		if f.Category == detect.CategoryPII {
			pii++
			continue
		}
		bySev[f.Severity]++
	}
	secrets := len(specific) - pii
	sessions := res.SessionCount(func(f *scan.Finding) bool { return !f.Generic })
	if len(specific) > 0 {
		what := plural(secrets, "unique secret", "unique secrets")
		if pii > 0 {
			what += fmt.Sprintf(" and %s", plural(pii, "PII item", "PII items"))
		}
		fmt.Fprintf(w, "  %s✖ %s across %s%s %s(%s)%s\n", p.red+p.bold, what, plural(sessions, "session", "sessions"), p.reset, p.dim, plural(occ, "occurrence", "occurrences"), p.reset)
	} else {
		fmt.Fprintf(w, "  %s✔ No high-confidence secrets found.%s\n", p.green+p.bold, p.reset)
	}
	var parts []string
	for _, s := range []detect.Severity{detect.Critical, detect.High, detect.Medium, detect.Low} {
		if n := bySev[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s%d %s%s", p.sev(s), n, s, p.reset))
		}
	}
	if len(parts) > 0 {
		fmt.Fprintf(w, "    %s\n", strings.Join(parts, " · "))
	}
	if len(generic) > 0 {
		hint := " — listed below"
		if !opt.All {
			hint = " — top 5 below, --all for every one"
		}
		fmt.Fprintf(w, "    %s+ %s from the generic rule%s%s\n", p.dim, plural(len(generic), "lower-confidence match", "lower-confidence matches"), hint, p.reset)
	}
	fmt.Fprintln(w)

	printed := 0
	var lastSev detect.Severity = -1
	for _, f := range specific {
		if opt.MaxFindings > 0 && printed >= opt.MaxFindings {
			fmt.Fprintf(w, "  %s… %d more (use --json or --html for the full list)%s\n\n", p.dim, len(specific)-printed, p.reset)
			break
		}
		if f.Severity != lastSev {
			fmt.Fprintf(w, "  %s── %s %s%s\n", p.sev(f.Severity), strings.ToUpper(f.Severity.String()), strings.Repeat("─", 50-len(f.Severity.String())), p.reset)
			lastSev = f.Severity
		}
		writeFinding(w, f, meta, p)
		printed++
	}

	if len(generic) > 0 {
		fmt.Fprintf(w, "  %s── POSSIBLE SECRETS (generic rule, verify manually) %s%s\n", p.dim, strings.Repeat("─", 8), p.reset)
		limit := len(generic)
		if !opt.All {
			limit = min(limit, 5)
		}
		for _, f := range generic[:limit] {
			l := f.Locations[0]
			fmt.Fprintf(w, "  %s●%s %s%s%s  %s×%d · %s · %s%s\n", p.blue, p.reset, p.cyan, f.Masked, p.reset,
				p.dim, f.Count, agents.DisplayName(l.Agent), shortPath(l.Project, meta.Home), p.reset)
			if l.Context != "" {
				fmt.Fprintf(w, "      %s%s%s\n", p.dim, l.Context, p.reset)
			}
		}
		if limit < len(generic) {
			fmt.Fprintf(w, "    %s… %d more%s\n", p.dim, len(generic)-limit, p.reset)
		}
		fmt.Fprintln(w)
	}

	if len(res.Errors) > 0 {
		fmt.Fprintf(w, "  %s%s could not be read (run with --verbose for details)%s\n\n", p.yellow, plural(len(res.Errors), "file", "files"), p.reset)
	}
	fmt.Fprintf(w, "  %sNext: rotate the credentials above, then scrub transcripts with `secretrail redact` (dry-run by default).%s\n\n", p.dim, p.reset)
}

func writeFinding(w io.Writer, f *scan.Finding, meta Meta, p palette) {
	fmt.Fprintf(w, "  %s●%s %s%s%s  %s%s%s\n", p.sev(f.Severity), p.reset, p.bold, f.RuleID, p.reset, p.cyan, f.Masked, p.reset)

	names := make([]string, len(f.Agents))
	for i, a := range f.Agents {
		names[i] = agents.DisplayName(a)
	}
	span := ""
	if !f.FirstSeen.IsZero() {
		span = " · " + f.FirstSeen.Local().Format("2006-01-02")
		if f.LastSeen.Sub(f.FirstSeen) > 24*time.Hour {
			span += " → " + f.LastSeen.Local().Format("2006-01-02")
		}
	}
	fmt.Fprintf(w, "    %sseen %d× in %s · %s%s%s\n", p.dim, f.Count, plural(f.Sessions, "session", "sessions"), strings.Join(names, ", "), span, p.reset)

	type rc struct {
		r agents.Role
		n int
	}
	var roles []rc
	for r, n := range f.Roles {
		roles = append(roles, rc{r, n})
	}
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].n != roles[j].n {
			return roles[i].n > roles[j].n
		}
		return roles[i].r < roles[j].r
	})
	var rs []string
	for _, r := range roles {
		rs = append(rs, fmt.Sprintf("%s ×%d", RoleLabel(r.r), r.n))
	}
	fmt.Fprintf(w, "    %swhere%s   %s\n", p.dim, p.reset, strings.Join(rs, ", "))

	if len(f.Locations) > 0 {
		l := f.Locations[0]
		loc := compactPath(shortPath(l.File, meta.Home), 64)
		if l.Line > 0 {
			loc += fmt.Sprintf(":%d", l.Line)
		}
		proj := ""
		if l.Project != "" {
			proj = shortPath(l.Project, meta.Home) + " · "
		}
		fmt.Fprintf(w, "    %sfirst%s   %ssession %s\n", p.dim, p.reset, proj, shortID(l.Session))
		fmt.Fprintf(w, "            %s%s%s\n", p.dim, loc, p.reset)
		if l.Context != "" {
			fmt.Fprintf(w, "    %scontext%s %s\n", p.dim, p.reset, l.Context)
		}
	}
	if len(f.Projects) > 1 {
		ps := make([]string, 0, 3)
		for _, pr := range f.Projects[:min(3, len(f.Projects))] {
			ps = append(ps, shortPath(pr, meta.Home))
		}
		more := ""
		if len(f.Projects) > 3 {
			more = fmt.Sprintf(" +%d more", len(f.Projects)-3)
		}
		fmt.Fprintf(w, "    %salso in%s %s%s\n", p.dim, p.reset, strings.Join(ps, ", "), more)
	}
	rem := remediate.For(f.RuleID)
	if rem.URL != "" {
		fmt.Fprintf(w, "    %srotate%s  %s%s%s\n", p.dim, p.reset, p.green, rem.URL, p.reset)
	} else {
		fmt.Fprintf(w, "    %sfix%s     %s\n", p.dim, p.reset, rem.Advice)
	}
	fmt.Fprintln(w)
}

// HomeDir returns the user's home directory or "".
func HomeDir() string {
	h, _ := os.UserHomeDir()
	return h
}
