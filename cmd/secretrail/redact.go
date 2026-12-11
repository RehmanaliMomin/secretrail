package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"

	"github.com/RehmanaliMomin/secretrail/internal/agents"
	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/RehmanaliMomin/secretrail/internal/redact"
)

func cmdRedact(args []string, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var c commonFlags
	c.register(fs)
	apply := fs.Bool("apply", false, "actually rewrite files (default is a dry run)")
	backupRoot := fs.String("backup-dir", "", "where originals are copied before rewriting (default ~/.secretrail/backups)")
	minSev := fs.String("min-severity", "low", "only redact findings at or above this severity")
	includeGeneric := fs.Bool("include-generic", false, "also redact generic (lower-confidence) matches")
	fps := fs.String("fingerprint", "", "comma-separated fingerprints (or prefixes) to redact, as shown in --json/--html reports")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: secretrail redact [flags]

Replace detected secrets in agent transcripts with [REDACTED:<rule>].

Dry run by default: nothing is written unless --apply is given. With --apply,
each file is backed up, rewritten to a temp file, validated, and atomically
swapped in. Files that change during the run (an agent still writing) are
skipped. Close your coding agents before applying.

Note: redacting a transcript may stop that session from being resumed by the
agent (e.g. signed reasoning blocks no longer verify). Rotate leaked
credentials first — redaction does not un-send them.

Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	c.paths = append(c.paths, fs.Args()...)
	sev, err := detect.ParseSeverity(*minSev)
	if err != nil {
		return 2, err
	}
	if sev == 0 {
		sev = detect.Low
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

	var progress func(int64, int64)
	if !c.quiet && isTTY(stderr) {
		progress = progressPrinter(stderr, "scanning")
	}
	plans, err := redact.Plan(ctx, det, targets, redact.Filter{
		MinSeverity: sev, IncludeGeneric: *includeGeneric, Fingerprints: splitList(*fps),
	}, c.workers, progress)
	if err != nil {
		return 2, err
	}
	home := c.home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	short := func(p string) string {
		if home != "" && strings.HasPrefix(p, home+string(filepath.Separator)) {
			return "~" + p[len(home):]
		}
		return p
	}

	if len(plans) == 0 {
		fmt.Fprintln(stdout, "Nothing to redact.")
		return 0, nil
	}

	secrets, matches, unsupported := 0, 0, 0
	for _, p := range plans {
		secrets += p.Secrets()
		matches += p.Matches
		if !p.Supported() {
			unsupported++
		}
	}
	verb := "Would redact"
	if *apply {
		verb = "Redacting"
	}
	fmt.Fprintf(stdout, "%s %d secret value(s) (%d matches) in %d file(s):\n\n", verb, secrets, matches, len(plans))
	for _, p := range plans {
		var rs []string
		for r, n := range p.Rules {
			rs = append(rs, fmt.Sprintf("%s×%d", r, n))
		}
		sort.Strings(rs)
		note := ""
		if !p.Supported() {
			note = "  (SQLite: not rewritable — delete the chat in the app)"
		}
		fmt.Fprintf(stdout, "  %-12s %s\n               %s%s\n", agents.DisplayName(p.Target.Agent), short(p.Target.Path), strings.Join(rs, ", "), note)
	}
	fmt.Fprintln(stdout)

	if !*apply {
		fmt.Fprintln(stdout, "Dry run: no files were changed. Close your coding agents, then re-run with --apply.")
		return 0, nil
	}

	root := *backupRoot
	if root == "" {
		root = filepath.Join(home, ".secretrail", "backups")
	}
	dir := redact.BackupDir(root)
	failed := 0
	done := 0
	for _, p := range plans {
		out, err := redact.Apply(p, dir)
		switch {
		case err != nil:
			failed++
			fmt.Fprintf(stderr, "  ✖ %s: %v\n", short(p.Target.Path), err)
		case out.Skipped != "":
			fmt.Fprintf(stdout, "  – %s: skipped (%s)\n", short(p.Target.Path), out.Skipped)
		default:
			done++
			fmt.Fprintf(stdout, "  ✔ %s: %d line(s) redacted\n", short(p.Target.Path), out.LinesChanged)
		}
	}
	fmt.Fprintf(stdout, "\nRedacted %d file(s). Originals backed up to %s — they still contain the secrets; delete that directory once you are satisfied.\n", done, short(dir))
	if failed > 0 {
		return 1, nil
	}
	return 0, nil
}
