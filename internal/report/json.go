package report

import (
	"encoding/json"
	"io"
	"time"

	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/RehmanaliMomin/secretrail/internal/remediate"
	"github.com/RehmanaliMomin/secretrail/internal/scan"
)

// JSONFinding is a finding plus remediation guidance.
type JSONFinding struct {
	*scan.Finding
	Remediation remediate.Info `json:"remediation"`
}

// JSONReport is the --json output schema.
type JSONReport struct {
	Tool        string             `json:"tool"`
	Version     string             `json:"version"`
	GeneratedAt time.Time          `json:"generated_at"`
	Summary     JSONSummary        `json:"summary"`
	Agents      []*scan.AgentStats `json:"agents"`
	Findings    []JSONFinding      `json:"findings"`
	Errors      []string           `json:"errors,omitempty"`
}

// JSONSummary holds headline numbers.
type JSONSummary struct {
	UniqueSecrets     int            `json:"unique_secrets"`
	UniquePII         int            `json:"unique_pii"`
	GenericCandidates int            `json:"generic_candidates"`
	Occurrences       int            `json:"occurrences"`
	SessionsWithLeaks int            `json:"sessions_with_findings"`
	BySeverity        map[string]int `json:"by_severity"`
	ByRule            map[string]int `json:"by_rule"`
	ByAgent           map[string]int `json:"by_agent"`
	FilesScanned      int            `json:"files_scanned"`
	BytesScanned      int64          `json:"bytes_scanned"`
	RecordsScanned    int64          `json:"records_scanned"`
	DurationSeconds   float64        `json:"duration_seconds"`
}

// Summarize computes headline numbers for a result.
func Summarize(res *scan.Result) JSONSummary {
	s := JSONSummary{
		BySeverity: map[string]int{}, ByRule: map[string]int{}, ByAgent: map[string]int{},
		FilesScanned: res.Files, BytesScanned: res.Bytes, RecordsScanned: res.Records,
		DurationSeconds: res.Duration.Seconds(),
	}
	for _, f := range res.Findings {
		switch {
		case f.Generic:
			s.GenericCandidates++
			continue
		case f.Category == detect.CategoryPII:
			s.UniquePII++
		default:
			s.UniqueSecrets++
		}
		s.Occurrences += f.Count
		s.BySeverity[f.Severity.String()]++
		s.ByRule[f.RuleID]++
		for _, a := range f.Agents {
			s.ByAgent[a]++
		}
	}
	s.SessionsWithLeaks = res.SessionCount(func(f *scan.Finding) bool { return !f.Generic })
	return s
}

// JSON writes the machine-readable report.
func JSON(w io.Writer, res *scan.Result, meta Meta) error {
	out := JSONReport{
		Tool: meta.Tool, Version: meta.Version, GeneratedAt: meta.GeneratedAt,
		Summary: Summarize(res), Agents: res.Agents, Errors: res.Errors,
		Findings: make([]JSONFinding, 0, len(res.Findings)),
	}
	for _, f := range res.Findings {
		out.Findings = append(out.Findings, JSONFinding{Finding: f, Remediation: remediate.For(f.RuleID)})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
