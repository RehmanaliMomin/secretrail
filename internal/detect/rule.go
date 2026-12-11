package detect

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// Severity ranks how bad a leaked value is.
type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
	Critical
)

func (s Severity) String() string {
	switch s {
	case Low:
		return "low"
	case Medium:
		return "medium"
	case High:
		return "high"
	case Critical:
		return "critical"
	}
	return "none"
}

// ParseSeverity parses a severity name. "none" returns 0.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "low", "any", "":
		return Low, nil
	case "medium":
		return Medium, nil
	case "high":
		return High, nil
	case "critical":
		return Critical, nil
	case "none", "never":
		return 0, nil
	}
	return 0, fmt.Errorf("unknown severity %q (want none|low|medium|high|critical)", s)
}

// Category separates credentials from personal data.
const (
	CategorySecret = "secret"
	CategoryPII    = "pii"
)

// Rule is a compiled detection rule.
type Rule struct {
	ID          string
	Description string
	Category    string
	Severity    Severity
	// Priority decides which rule wins when two matches overlap. Generic
	// rules are 0, loose/heuristic rules 1, provider-specific rules 2.
	Priority int
	// Source is "gitleaks" or "secretrail".
	Source string

	re          *regexp.Regexp
	secretGroup int
	entropy     float64
	keywords    []string
	allow       []*allowlist
	validate    func(string) bool
	window      int
	before      int
	// assign marks gitleaks' "<keyword> ... = <value>" rules, which can be
	// pre-filtered on the presence of an assignment operator.
	assign bool
}

// Generic reports whether the rule is a low-confidence catch-all.
func (r *Rule) Generic() bool { return r.Priority == 0 }

type allowlist struct {
	target    string // "secret" (default), "match" or "line"
	and       bool
	regexes   []*regexp.Regexp
	stopwords []string
}

func (a *allowlist) allowed(secret, match, line string) bool {
	target := secret
	switch a.target {
	case "match":
		target = match
	case "line":
		target = line
	}
	regexHit := false
	for _, re := range a.regexes {
		if re.MatchString(target) {
			regexHit = true
			break
		}
	}
	stopHit := false
	if len(a.stopwords) > 0 {
		ls := strings.ToLower(secret)
		for _, w := range a.stopwords {
			if strings.Contains(ls, w) {
				stopHit = true
				break
			}
		}
	}
	if a.and {
		ok := true
		if len(a.regexes) > 0 {
			ok = ok && regexHit
		}
		if len(a.stopwords) > 0 {
			ok = ok && stopHit
		}
		return ok
	}
	return regexHit || stopHit
}

// --- TOML loading (gitleaks-compatible schema plus a few extensions) ---

type tomlAllowlist struct {
	Description string   `toml:"description"`
	Condition   string   `toml:"condition"`
	RegexTarget string   `toml:"regexTarget"`
	Regexes     []string `toml:"regexes"`
	Stopwords   []string `toml:"stopwords"`
	Paths       []string `toml:"paths"`
	Commits     []string `toml:"commits"`
}

type tomlRule struct {
	ID          string          `toml:"id"`
	Description string          `toml:"description"`
	Regex       string          `toml:"regex"`
	SecretGroup int             `toml:"secretGroup"`
	Entropy     float64         `toml:"entropy"`
	Keywords    []string        `toml:"keywords"`
	Path        string          `toml:"path"`
	Tags        []string        `toml:"tags"`
	Allowlists  []tomlAllowlist `toml:"allowlists"`
	// secretrail extensions
	Severity string `toml:"severity"`
	Priority *int   `toml:"priority"`
	Window   int    `toml:"window"`
	Before   int    `toml:"before"`
	Validate string `toml:"validate"`
	Category string `toml:"category"`
}

type tomlConfig struct {
	Allowlist  *tomlAllowlist  `toml:"allowlist"`
	Allowlists []tomlAllowlist `toml:"allowlists"`
	Rules      []tomlRule      `toml:"rules"`
}

func compileAllowlist(t tomlAllowlist) (*allowlist, error) {
	a := &allowlist{target: t.RegexTarget, and: strings.EqualFold(t.Condition, "AND")}
	// Path and commit conditions cannot be evaluated for transcript content.
	// Under OR they simply never fire; under AND they can never be satisfied.
	if a.and && (len(t.Paths) > 0 || len(t.Commits) > 0) {
		return nil, nil
	}
	for _, r := range t.Regexes {
		re, err := regexp.Compile(r)
		if err != nil {
			return nil, err
		}
		a.regexes = append(a.regexes, re)
	}
	for _, w := range t.Stopwords {
		a.stopwords = append(a.stopwords, strings.ToLower(w))
	}
	if len(a.regexes) == 0 && len(a.stopwords) == 0 {
		return nil, nil
	}
	return a, nil
}

// priorityOverrides marks gitleaks rules that detect a credential by its
// surroundings (a curl flag) rather than its format, so that a format rule
// (e.g. github-pat) names the same value when both match.
var priorityOverrides = map[string]int{
	"curl-auth-header": 1,
	"curl-auth-user":   1,
}

// assignmentConstruct is the operator group gitleaks' keyword-assignment
// rules share; see assignWindows.
const assignmentConstruct = `(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)`

// keywordOverrides tightens keywords that are too broad for prose-heavy
// transcripts without changing what the rule can match.
var keywordOverrides = map[string][]string{
	// gitleaks uses "ey", which fires on every "key". JWT headers are
	// base64 of `{"` and therefore always start with "eyJ".
	"jwt": {"eyj"},
	// gitleaks also keys on "s." for pre-2022 Vault tokens, which fires on
	// nearly every sentence. Only current hvs./hvb. tokens are pre-filtered.
	"vault-service-token": {"hvs.", "hvb."},
}

func loadRules(src, source string) ([]*Rule, []*allowlist, error) {
	var cfg tomlConfig
	if _, err := toml.Decode(src, &cfg); err != nil {
		return nil, nil, fmt.Errorf("parse %s rules: %w", source, err)
	}
	var global []*allowlist
	gl := cfg.Allowlists
	if cfg.Allowlist != nil {
		gl = append(gl, *cfg.Allowlist)
	}
	for _, t := range gl {
		a, err := compileAllowlist(t)
		if err != nil {
			return nil, nil, fmt.Errorf("%s global allowlist: %w", source, err)
		}
		if a != nil {
			global = append(global, a)
		}
	}

	var rules []*Rule
	for _, tr := range cfg.Rules {
		if tr.Regex == "" || tr.Path != "" {
			// Path-scoped rules (e.g. "*.tf only") need a filename, which
			// transcript content does not have.
			continue
		}
		re, err := regexp.Compile(tr.Regex)
		if err != nil {
			return nil, nil, fmt.Errorf("rule %s: %w", tr.ID, err)
		}
		r := &Rule{
			ID:          tr.ID,
			Description: tr.Description,
			Category:    CategorySecret,
			Source:      source,
			re:          re,
			secretGroup: tr.SecretGroup,
			entropy:     tr.Entropy,
			keywords:    tr.Keywords,
			window:      tr.Window,
			before:      tr.Before,
		}
		r.assign = strings.Contains(tr.Regex, assignmentConstruct)
		if kw, ok := keywordOverrides[tr.ID]; ok && source == "gitleaks" {
			r.keywords = kw
		}
		if tr.Category != "" {
			r.Category = tr.Category
		}
		switch {
		case tr.Priority != nil:
			r.Priority = *tr.Priority
		case priorityOverrides[tr.ID] != 0:
			r.Priority = priorityOverrides[tr.ID]
		case strings.HasPrefix(tr.ID, "generic"):
			r.Priority = 0
		default:
			r.Priority = 2
		}
		if tr.Severity != "" {
			s, err := ParseSeverity(tr.Severity)
			if err != nil {
				return nil, nil, fmt.Errorf("rule %s: %w", tr.ID, err)
			}
			r.Severity = s
		} else {
			r.Severity = defaultSeverity(tr.ID)
		}
		if r.before == 0 {
			r.before = windowBefore
		}
		if r.window == 0 {
			r.window = 1024
			if strings.Contains(tr.Regex, "PRIVATE KEY") {
				r.window = 32 << 10
			}
		}
		if tr.Validate == "" && source == "gitleaks" {
			tr.Validate = ruleValidators[tr.ID]
		}
		if tr.Validate != "" {
			v, ok := validators[tr.Validate]
			if !ok {
				return nil, nil, fmt.Errorf("rule %s: unknown validator %q", tr.ID, tr.Validate)
			}
			r.validate = v
		}
		for _, ta := range tr.Allowlists {
			a, err := compileAllowlist(ta)
			if err != nil {
				return nil, nil, fmt.Errorf("rule %s allowlist: %w", tr.ID, err)
			}
			if a != nil {
				r.allow = append(r.allow, a)
			}
		}
		rules = append(rules, r)
	}
	return rules, global, nil
}

func defaultSeverity(id string) Severity {
	switch {
	case id == "generic-api-key":
		return Low
	case strings.HasSuffix(id, "-client-id"), strings.HasSuffix(id, "-access-id"),
		strings.HasSuffix(id, "-pub-key"), strings.HasSuffix(id, "-public-key"),
		strings.HasSuffix(id, "-api-id"), id == "sumologic-access-id":
		return Low
	case id == "private-key", id == "aws-access-token", id == "azure-ad-client-secret",
		strings.HasPrefix(id, "anthropic-"), strings.HasPrefix(id, "openai-"),
		strings.HasPrefix(id, "aws-amazon-bedrock"),
		id == "github-pat", id == "github-fine-grained-pat", id == "github-oauth",
		id == "github-app-token", id == "github-refresh-token",
		id == "gitlab-pat", id == "gitlab-pat-routable",
		id == "1password-service-account-token", id == "1password-secret-key",
		id == "age-secret-key", id == "hashicorp-tf-api-token",
		id == "vault-service-token", id == "doppler-api-token", id == "pulumi-api-token":
		return Critical
	case id == "jwt", id == "jwt-base64", strings.HasPrefix(id, "curl-auth"),
		strings.Contains(id, "webhook"), id == "easypost-test-api-token":
		return Medium
	}
	return High
}
