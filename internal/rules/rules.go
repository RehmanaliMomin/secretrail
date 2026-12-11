// Package rules holds the embedded detection rule sets.
//
// gitleaks.toml is the default rule set from gitleaks
// (https://github.com/gitleaks/gitleaks), vendored unmodified under the MIT
// license (see gitleaks/LICENSE and THIRD_PARTY_NOTICES). secretrail.toml adds
// rules for AI-provider credentials and connection strings that gitleaks does
// not cover, and pii.toml holds the opt-in PII rules.
package rules

import _ "embed"

// Gitleaks is the vendored gitleaks default configuration.
//
//go:embed gitleaks/gitleaks.toml
var Gitleaks string

// GitleaksVersion is the gitleaks release the rules were vendored from.
const GitleaksVersion = "v8.30.1"

// Secretrail contains secretrail's additional secret rules.
//
//go:embed secretrail.toml
var Secretrail string

// PII contains the opt-in, low-noise PII rules.
//
//go:embed pii.toml
var PII string
