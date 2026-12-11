package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Fingerprint returns a stable identifier for a secret value. It is a
// truncated, domain-separated SHA-256 so that identical secrets group
// together across agents without the report containing the value.
func Fingerprint(secret string) string {
	h := sha256.Sum256([]byte("secretrail/v1\x00" + secret))
	return hex.EncodeToString(h[:6])
}

// Mask renders a secret for display. It never reveals more than a short,
// non-secret prefix (e.g. "sk-ant-") and the last four characters, and never
// more than a third of the value in total.
func Mask(secret string, category string) string {
	if category == CategoryPII {
		d := digitsOnly(secret)
		if len(d) >= 12 && len(d) == len(strings.NewReplacer(" ", "", "-", "").Replace(secret)) {
			return "•••• " + d[len(d)-4:]
		}
		if len(secret) > 8 {
			return secret[:2] + "••…" + secret[len(secret)-4:]
		}
		return "••••"
	}
	if strings.HasPrefix(secret, "-----BEGIN") {
		if i := strings.Index(secret[5:], "-----"); i >= 0 {
			return secret[:i+10] + "…"
		}
		return "-----BEGIN …"
	}
	n := len(secret)
	prefix := 0
	// Provider prefix: everything up to the last separator in the first 14
	// bytes, e.g. "sk-ant-api03-", "ghp_", "xoxb-".
	for i := 0; i < min(n, 14); i++ {
		if c := secret[i]; c == '-' || c == '_' || c == '.' {
			prefix = i + 1
		}
	}
	if prefix == 0 {
		prefix = min(4, n/5)
	}
	suffix := 0
	switch {
	case n >= 20:
		suffix = 4
	case n >= 12:
		suffix = 2
	}
	// Never reveal more than a third of the value.
	for prefix+suffix > n/3 && prefix > 0 {
		prefix--
	}
	for prefix+suffix > n/3 && suffix > 0 {
		suffix--
	}
	out := secret[:prefix] + "…" + secret[n-suffix:]
	return sanitize(out)
}

// tokenRe matches runs that could be credentials in surrounding context.
var tokenRe = regexp.MustCompile(`[A-Za-z0-9_\-+/.~]{8,}={0,2}`)

// Context returns a short, single-line snippet around text[start:end] with
// the secret replaced by its mask and any other credential-looking tokens in
// the snippet masked as well.
func Context(text []byte, start, end int, masked string, radius int) string {
	lo := max(0, start-radius)
	hi := min(len(text), end+radius)
	// Stay on the secret's line(s).
	if i := strings.LastIndexByte(string(text[lo:start]), '\n'); i >= 0 {
		lo += i + 1
	}
	if i := strings.IndexByte(string(text[end:hi]), '\n'); i >= 0 {
		hi = end + i
	}
	before := maskTokens(string(text[lo:start]))
	after := maskTokens(string(text[end:hi]))
	// Avoid cutting a UTF-8 sequence in half at the edges.
	before = strings.TrimLeftFunc(before, func(r rune) bool { return r == utf8.RuneError })
	after = strings.TrimRightFunc(after, func(r rune) bool { return r == utf8.RuneError })
	s := before + "⟦" + masked + "⟧" + after
	s = sanitize(s)
	s = strings.Join(strings.Fields(s), " ")
	if lo > 0 {
		s = "…" + s
	}
	if hi < len(text) {
		s += "…"
	}
	return s
}

func maskTokens(s string) string {
	return tokenRe.ReplaceAllStringFunc(s, func(tok string) string {
		if looksSensitive(tok) {
			return tok[:2] + "…"
		}
		return tok
	})
}

// looksSensitive is deliberately aggressive: context is cosmetic, so it is
// better to over-mask an identifier than to leak an undetected password.
func looksSensitive(tok string) bool {
	var letters, digits int
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case (c|0x20) >= 'a' && (c|0x20) <= 'z':
			letters++
		}
	}
	if digits > 0 && letters > 0 && len(tok) >= 10 {
		return true
	}
	return len(tok) >= 20 && ShannonEntropy(tok) >= 4.3
}

func sanitize(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
}
