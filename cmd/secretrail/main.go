// Command secretrail finds secrets, API keys, private keys and PII that have
// already been sent to AI coding agents, by scanning their local transcripts.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/RehmanaliMomin/secretrail/internal/agents"
	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/RehmanaliMomin/secretrail/internal/report"
	"github.com/RehmanaliMomin/secretrail/internal/rules"
	"github.com/RehmanaliMomin/secretrail/internal/scan"
)

// version is set by goreleaser via -ldflags.
var version = "dev"

func toolVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

const usage = `secretrail — find the secrets you've already sent to AI coding agents.

Usage:
  secretrail [scan] [flags]     scan all agent transcripts (default)
  secretrail redact [flags]     replace secrets in transcripts with [REDACTED:rule]
  secretrail agents             show supported agents and where their data lives
  secretrail rules              list detection rules
  secretrail version

Run 'secretrail <command> -h' for command flags.
Everything runs locally; secretrail makes no network requests.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "scan"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	code := 0
	switch cmd {
	case "scan":
		code, err = cmdScan(args, stdout, stderr)
	case "redact":
		code, err = cmdRedact(args, stdout, stderr)
	case "agents":
		err = cmdAgents(args, stdout)
	case "rules":
		err = cmdRules(args, stdout)
	case "version", "--version":
		fmt.Fprintf(stdout, "secretrail %s (gitleaks rules %s)\n", toolVersion(), rules.GitleaksVersion)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "secretrail: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(stderr, "secretrail: %v\n", err)
		return 2
	}
	return code
}

// commonFlags are shared by scan and redact.
type commonFlags struct {
	agentList string
	paths     multiFlag
	home      string
	pii       bool
	noGeneric bool
	since     string
	workers   int
	only      string
	disable   string
	verbose   bool
	quiet     bool
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func (c *commonFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.agentList, "agent", "", "comma-separated agents to scan (default: all). See `secretrail agents`")
	fs.Var(&c.paths, "path", "additional file or directory to scan (repeatable); with --agent=none scans only these")
	fs.StringVar(&c.home, "home", "", "home directory to discover agent data in (default: $HOME)")
	fs.BoolVar(&c.pii, "pii", false, "also detect PII (payment cards, IBANs)")
	fs.BoolVar(&c.noGeneric, "no-generic", false, "disable the low-confidence generic-api-key rule")
	fs.StringVar(&c.since, "since", "", "only consider activity after this time: duration (72h, 30d) or date (2026-01-31)")
	fs.IntVar(&c.workers, "workers", 0, "parallel workers (default: number of CPUs)")
	fs.StringVar(&c.only, "rule", "", "comma-separated rule ids to run (default: all)")
	fs.StringVar(&c.disable, "disable-rule", "", "comma-separated rule ids to skip")
	fs.BoolVar(&c.verbose, "verbose", false, "print unreadable files and other warnings")
	fs.BoolVar(&c.quiet, "quiet", false, "no progress output")
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseSince(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if strings.HasSuffix(s, "d") {
		if n, err := strconv.Atoi(strings.TrimSuffix(s, "d")); err == nil {
			return time.Now().Add(-time.Duration(n) * 24 * time.Hour), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil {
		return time.Now().Add(-d), nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid --since %q (use e.g. 72h, 30d or 2026-01-31)", s)
}

// discover resolves the scan targets for the selected agents and paths.
func (c *commonFlags) discover(stderr io.Writer) ([]*agents.Target, error) {
	home := c.home
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		home = h
	}
	env := &agents.Env{Home: home}
	if c.verbose {
		env.Warn = func(f string, a ...any) { fmt.Fprintf(stderr, "warning: "+f+"\n", a...) }
	}
	var selected []agents.Agent
	switch c.agentList {
	case "", "all":
		selected = agents.All()
	case "none":
	default:
		for _, id := range splitList(c.agentList) {
			a := agents.ByID(id)
			if a == nil {
				return nil, fmt.Errorf("unknown agent %q (see `secretrail agents`)", id)
			}
			selected = append(selected, a)
		}
	}
	var targets []*agents.Target
	seen := map[string]bool{}
	for _, a := range selected {
		ts, err := a.Discover(env)
		if err != nil {
			fmt.Fprintf(stderr, "warning: %s: %v\n", a.Name(), err)
			continue
		}
		for _, t := range ts {
			if !seen[t.Path] {
				seen[t.Path] = true
				targets = append(targets, t)
			}
		}
	}
	for _, t := range agents.PathTargets(c.paths) {
		if !seen[t.Path] {
			seen[t.Path] = true
			targets = append(targets, t)
		}
	}
	return targets, nil
}

func (c *commonFlags) detector() (*detect.Detector, error) {
	return detect.New(detect.Options{
		PII:       c.pii,
		NoGeneric: c.noGeneric,
		Only:      splitList(c.only),
		Disable:   splitList(c.disable),
	})
}

func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func progressPrinter(stderr io.Writer, label string) func(done, total int64) {
	start := time.Now()
	return func(done, total int64) {
		pct := 100.0
		if total > 0 {
			pct = float64(done) / float64(total) * 100
		}
		fmt.Fprintf(stderr, "\r\x1b[2K  %s %5.1f%%  %s / %s  %s", label, pct, humanBytes(done), humanBytes(total),
			time.Since(start).Round(100*time.Millisecond))
		if done >= total {
			fmt.Fprint(stderr, "\r\x1b[2K")
		}
	}
}

func humanBytes(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB", "TB"} {
		if f < 1024 || u == "TB" {
			if u == "B" {
				return fmt.Sprintf("%d B", n)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1024
	}
	return ""
}

func cmdScan(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c commonFlags
	c.register(fs)
	jsonOut := fs.Bool("json", false, "write a JSON report to stdout (or --output)")
	sarifOut := fs.Bool("sarif", false, "write a SARIF 2.1.0 report to stdout (or --output)")
	htmlOut := fs.String("html", "", "also write a self-contained HTML report to this file")
	output := fs.String("output", "", "write the JSON/SARIF/text report to this file instead of stdout")
	failOn := fs.String("fail-on", "low", "exit 1 if a finding at or above this severity exists: none|low|medium|high|critical (generic matches never fail)")
	all := fs.Bool("all", false, "list every generic (lower-confidence) match")
	maxN := fs.Int("max", 50, "max findings to print in the terminal report (0 = all)")
	noContext := fs.Bool("no-context", false, "omit masked context snippets")
	contextN := fs.Int("context", 32, "bytes of masked context to show on each side of a finding")
	noColor := fs.Bool("no-color", false, "disable colors (same as --color=never; NO_COLOR is honoured)")
	colorMode := fs.String("color", "auto", "colorize output: auto|always|never")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: secretrail scan [flags]\n\nScan local AI coding-agent transcripts for leaked secrets.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	if fs.NArg() > 0 {
		c.paths = append(c.paths, fs.Args()...)
	}
	if p := os.Getenv("SECRETRAIL_CPUPROFILE"); p != "" { // development aid
		if f, err := os.Create(p); err == nil {
			_ = pprof.StartCPUProfile(f)
			defer func() { pprof.StopCPUProfile(); f.Close() }()
		}
	}
	threshold, err := detect.ParseSeverity(*failOn)
	if err != nil {
		return 2, err
	}
	since, err := parseSince(c.since)
	if err != nil {
		return 2, err
	}
	det, err := c.detector()
	if err != nil {
		return 2, err
	}
	targets, err := c.discover(stderr)
	if err != nil {
		return 2, err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cfg := scan.Config{Detector: det, Workers: c.workers, Since: since, ContextRadius: *contextN}
	if *noContext {
		cfg.ContextRadius = 0
	}
	if !c.quiet && isTTY(stderr) {
		cfg.Progress = progressPrinter(stderr, "scanning")
	}
	res, err := scan.Run(ctx, cfg, targets)
	if err != nil {
		return 2, err
	}
	if c.verbose {
		for _, e := range res.Errors {
			fmt.Fprintf(stderr, "warning: %s\n", e)
		}
	}

	home := c.home
	if home == "" {
		home = report.HomeDir()
	}
	meta := report.Meta{Tool: "secretrail", Version: toolVersion(), GeneratedAt: time.Now().UTC(), Home: home, PII: c.pii}

	out := stdout
	if *output != "" {
		f, err := os.OpenFile(*output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return 2, err
		}
		defer f.Close()
		out = f
	}
	switch {
	case *jsonOut:
		err = report.JSON(out, res, meta)
	case *sarifOut:
		err = report.SARIF(out, res, meta)
	default:
		var color bool
		switch *colorMode {
		case "always":
			color = true
		case "never":
		case "auto":
			color = !*noColor && os.Getenv("NO_COLOR") == "" && *output == "" && isTTY(stdout)
		default:
			return 2, fmt.Errorf("invalid --color %q (want auto|always|never)", *colorMode)
		}
		report.Text(out, res, meta, report.TextOptions{Color: color, All: *all, MaxFindings: *maxN})
	}
	if err != nil {
		return 2, err
	}
	if *htmlOut != "" {
		f, err := os.OpenFile(*htmlOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return 2, err
		}
		if err := report.HTML(f, res, meta); err != nil {
			f.Close()
			return 2, err
		}
		if err := f.Close(); err != nil {
			return 2, err
		}
		fmt.Fprintf(stderr, "HTML report written to %s\n", *htmlOut)
	}

	if threshold > 0 {
		for _, f := range res.Findings {
			if !f.Generic && f.Severity >= threshold {
				return 1, nil
			}
		}
	}
	return 0, nil
}

func cmdAgents(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("agents", flag.ContinueOnError)
	home := fs.String("home", "", "home directory (default: $HOME)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	h := *home
	if h == "" {
		h, _ = os.UserHomeDir()
	}
	env := &agents.Env{Home: h}
	fmt.Fprintf(stdout, "%-14s %-8s %7s %10s  %s\n", "ID", "STATUS", "FILES", "SIZE", "LOCATIONS")
	for _, a := range agents.All() {
		ts, _ := a.Discover(env)
		var size int64
		for _, t := range ts {
			size += t.Size
		}
		status := "found"
		if len(ts) == 0 {
			status = "-"
		}
		fmt.Fprintf(stdout, "%-14s %-8s %7d %10s  %s\n", a.ID(), status, len(ts), humanBytes(size), strings.Join(a.Locations(env), ", "))
	}
	return nil
}

func cmdRules(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	pii := fs.Bool("pii", false, "include PII rules")
	if err := fs.Parse(args); err != nil {
		return err
	}
	d, err := detect.New(detect.Options{PII: *pii})
	if err != nil {
		return err
	}
	rs := append([]*detect.Rule(nil), d.Rules...)
	sort.Slice(rs, func(i, j int) bool { return rs[i].ID < rs[j].ID })
	fmt.Fprintf(stdout, "%-48s %-9s %-10s %s\n", "RULE", "SEVERITY", "SOURCE", "DESCRIPTION")
	for _, r := range rs {
		desc := r.Description
		if len(desc) > 80 {
			desc = desc[:77] + "..."
		}
		fmt.Fprintf(stdout, "%-48s %-9s %-10s %s\n", r.ID, r.Severity, r.Source, desc)
	}
	fmt.Fprintf(stdout, "\n%d rules (gitleaks %s rules, MIT licensed, plus secretrail additions)\n", len(rs), rules.GitleaksVersion)
	return nil
}
