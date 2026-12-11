package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"sort"

	"github.com/RehmanaliMomin/secretrail/internal/detect"
	"github.com/RehmanaliMomin/secretrail/internal/remediate"
	"github.com/RehmanaliMomin/secretrail/internal/scan"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	ShortDescription sarifText         `json:"shortDescription"`
	Help             *sarifText        `json:"help,omitempty"`
	HelpURI          string            `json:"helpUri,omitempty"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func sarifLevel(s detect.Severity) string {
	switch s {
	case detect.Critical, detect.High:
		return "error"
	case detect.Medium:
		return "warning"
	}
	return "note"
}

// SARIF writes a SARIF 2.1.0 log with one result per unique secret.
func SARIF(w io.Writer, res *scan.Result, meta Meta) error {
	rules := map[string]sarifRule{}
	var results []sarifResult
	for _, f := range res.Findings {
		if _, ok := rules[f.RuleID]; !ok {
			rem := remediate.For(f.RuleID)
			r := sarifRule{ID: f.RuleID, ShortDescription: sarifText{f.Description}, HelpURI: rem.URL,
				Properties: map[string]string{"security-severity-label": f.Severity.String()}}
			if rem.Advice != "" {
				r.Help = &sarifText{rem.Advice}
			}
			rules[f.RuleID] = r
		}
		var locs []sarifLocation
		for _, l := range f.Locations[:min(len(f.Locations), 10)] {
			u := url.URL{Scheme: "file", Path: filepath.ToSlash(l.File)}
			pl := sarifPhysical{ArtifactLocation: sarifArtifact{URI: u.String()}}
			if l.Line > 0 {
				pl.Region = &sarifRegion{StartLine: l.Line}
			}
			locs = append(locs, sarifLocation{PhysicalLocation: pl})
		}
		results = append(results, sarifResult{
			RuleID: f.RuleID,
			Level:  sarifLevel(f.Severity),
			Message: sarifText{fmt.Sprintf("%s %s seen %d times in %d sessions (%v)",
				f.Description, f.Masked, f.Count, f.Sessions, f.Agents)},
			Locations:           locs,
			PartialFingerprints: map[string]string{"secretrail/v1": f.Fingerprint},
		})
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	driver := sarifDriver{Name: meta.Tool, Version: meta.Version, InformationURI: "https://github.com/RehmanaliMomin/secretrail"}
	for _, id := range ids {
		driver.Rules = append(driver.Rules, rules[id])
	}
	if results == nil {
		results = []sarifResult{}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: results}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
