package report

import (
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"

	"github.com/RehmanaliMomin/secretrail/internal/agents"
	"github.com/RehmanaliMomin/secretrail/internal/remediate"
	"github.com/RehmanaliMomin/secretrail/internal/scan"
)

type htmlFinding struct {
	*scan.Finding
	Severity    string
	AgentNames  string
	RoleSummary string
	Remediation remediate.Info
	Where       []htmlLoc
}

type htmlLoc struct {
	Agent, Project, Session, File, Role, Time, Context string
	Line                                               int
}

type htmlAgent struct {
	Name                      string
	Sessions, Files, Findings int
	Size                      string
}

type htmlData struct {
	Meta     Meta
	Summary  JSONSummary
	Size     string
	Duration string
	Agents   []htmlAgent
	Specific []htmlFinding
	Generic  []htmlFinding
}

// HTML writes a self-contained, offline HTML report (no external assets).
func HTML(w io.Writer, res *scan.Result, meta Meta) error {
	d := htmlData{
		Meta: meta, Summary: Summarize(res), Size: humanBytes(res.Bytes),
		Duration: roundDuration(res.Duration).String(),
	}
	for _, a := range res.Agents {
		d.Agents = append(d.Agents, htmlAgent{agents.DisplayName(a.Agent), a.Sessions, a.Files, a.Findings, humanBytes(a.Bytes)})
	}
	for _, f := range res.Findings {
		hf := htmlFinding{Finding: f, Severity: f.Severity.String(), Remediation: remediate.For(f.RuleID)}
		var names []string
		for _, a := range f.Agents {
			names = append(names, agents.DisplayName(a))
		}
		hf.AgentNames = strings.Join(names, ", ")
		var roles []string
		for r, n := range f.Roles {
			roles = append(roles, fmt.Sprintf("%s ×%d", RoleLabel(r), n))
		}
		sort.Strings(roles)
		hf.RoleSummary = strings.Join(roles, ", ")
		for _, l := range f.Locations {
			t := ""
			if !l.Time.IsZero() {
				t = l.Time.Local().Format("2006-01-02 15:04")
			}
			hf.Where = append(hf.Where, htmlLoc{
				Agent: agents.DisplayName(l.Agent), Project: shortPath(l.Project, meta.Home), Session: l.Session,
				File: shortPath(l.File, meta.Home), Role: RoleLabel(l.Role), Time: t, Context: l.Context, Line: l.Line,
			})
		}
		if f.Generic {
			d.Generic = append(d.Generic, hf)
		} else {
			d.Specific = append(d.Specific, hf)
		}
	}
	return htmlTmpl.Execute(w, d)
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"date": func(f *scan.Finding) string {
		if f.FirstSeen.IsZero() {
			return ""
		}
		s := f.FirstSeen.Local().Format("2006-01-02")
		if l := f.LastSeen.Local().Format("2006-01-02"); l != s {
			s += " → " + l
		}
		return s
	},
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>secretrail report</title>
<style>
:root{--bg:#fff;--fg:#1d2330;--mut:#667085;--line:#e4e7ec;--card:#f9fafb;--crit:#b42318;--high:#d92d20;--med:#b54708;--low:#175cd3;--ok:#067647}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--mut:#8b949e;--line:#30363d;--card:#161b22;--crit:#ff7b72;--high:#ffa198;--med:#e3b341;--low:#79c0ff;--ok:#56d364}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;background:var(--bg);color:var(--fg)}
main{max-width:1100px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:32px 0 12px}
.mut{color:var(--mut)}code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.tile b{display:block;font-size:24px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
td.num,th.num{text-align:right}
.sev{display:inline-block;border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600;color:#fff}
.sev.critical{background:var(--crit)}.sev.high{background:var(--high)}.sev.medium{background:var(--med)}.sev.low{background:var(--low)}
details{border:1px solid var(--line);border-radius:10px;margin:10px 0;background:var(--card)}
summary{cursor:pointer;padding:12px 14px;display:flex;gap:12px;align-items:center;flex-wrap:wrap;list-style:none}
summary::-webkit-details-marker{display:none}
.body{padding:0 14px 14px}.ctx{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:6px 8px;overflow-x:auto;white-space:pre-wrap;word-break:break-all}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}input[type=search]{flex:1;min-width:220px;padding:7px 10px;border-radius:8px;border:1px solid var(--line);background:var(--bg);color:var(--fg)}
a{color:var(--low)}.ok{color:var(--ok);font-weight:600}
footer{margin-top:40px;color:var(--mut);font-size:12px}
</style>
</head>
<body><main>
<h1>secretrail report</h1>
<div class="mut">{{.Meta.Tool}} {{.Meta.Version}} · generated {{.Meta.GeneratedAt.Format "2006-01-02 15:04 MST"}} · scanned {{.Summary.FilesScanned}} files ({{.Size}}) in {{.Duration}}. Values are masked; this file contains no raw secrets.</div>

<div class="tiles">
<div class="tile"><b>{{.Summary.UniqueSecrets}}</b>unique secrets</div>
<div class="tile"><b>{{.Summary.SessionsWithLeaks}}</b>sessions affected</div>
<div class="tile"><b>{{.Summary.Occurrences}}</b>occurrences</div>
{{if .Meta.PII}}<div class="tile"><b>{{.Summary.UniquePII}}</b>PII items</div>{{end}}
<div class="tile"><b>{{.Summary.GenericCandidates}}</b>generic candidates</div>
</div>

<h2>Agents</h2>
<table><tr><th>Agent</th><th class="num">Sessions</th><th class="num">Files</th><th class="num">Size</th><th class="num">Findings</th></tr>
{{range .Agents}}<tr><td>{{.Name}}</td><td class="num">{{.Sessions}}</td><td class="num">{{.Files}}</td><td class="num">{{.Size}}</td><td class="num">{{.Findings}}</td></tr>{{end}}
</table>

<h2>Findings</h2>
<div class="filters"><input type="search" id="q" placeholder="Filter by rule, agent, project, role…" oninput="filter()"></div>
{{if not .Specific}}<p class="ok">✔ No high-confidence secrets found.</p>{{end}}
{{range .Specific}}{{template "finding" .}}{{end}}

{{if .Generic}}
<h2>Possible secrets <span class="mut">(generic rule — verify manually)</span></h2>
{{range .Generic}}{{template "finding" .}}{{end}}
{{end}}

<footer>Detection rules: gitleaks (MIT) plus secretrail additions. Everything was computed locally; secretrail makes no network requests.</footer>
</main>
<script>
function filter(){var q=document.getElementById('q').value.toLowerCase();document.querySelectorAll('details').forEach(function(d){d.style.display=d.textContent.toLowerCase().indexOf(q)>=0?'':'none'})}
</script>
</body></html>
{{define "finding"}}<details>
<summary><span class="sev {{.Severity}}">{{.Severity}}</span><b>{{.RuleID}}</b><code>{{.Masked}}</code><span class="mut">×{{.Count}} · {{.Sessions}} session(s) · {{.AgentNames}} · {{date .Finding}}</span></summary>
<div class="body">
<p class="mut">{{.Description}}<br>Seen as: {{.RoleSummary}}</p>
<p>{{if .Remediation.URL}}<b>Rotate:</b> <a href="{{.Remediation.URL}}" rel="noopener noreferrer">{{.Remediation.URL}}</a> — {{end}}{{.Remediation.Advice}}</p>
<table><tr><th>When</th><th>Agent</th><th>Project / session</th><th>Seen as</th><th>Context</th></tr>
{{range .Where}}<tr><td class="mono">{{.Time}}</td><td>{{.Agent}}</td><td><span class="mono">{{.Project}}</span><br><span class="mut mono">{{.Session}}</span><br><span class="mut mono">{{.File}}{{if .Line}}:{{.Line}}{{end}}</span></td><td>{{.Role}}</td><td>{{if .Context}}<div class="ctx mono">{{.Context}}</div>{{end}}</td></tr>{{end}}
</table>
<p class="mut mono">fingerprint {{.Fingerprint}}</p>
</div></details>{{end}}`))
