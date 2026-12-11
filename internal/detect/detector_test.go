package detect

import (
	"strings"
	"testing"

	"github.com/RehmanaliMomin/secretrail/internal/fakes"
)

func newDet(t *testing.T, opts Options) *Detector {
	t.Helper()
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func detectOne(t *testing.T, d *Detector, text string) []Match {
	t.Helper()
	return append([]Match(nil), d.Detect([]byte(text), d.NewScratch())...)
}

func TestRulesLoad(t *testing.T) {
	d := newDet(t, Options{PII: true})
	if len(d.Rules) < 200 {
		t.Fatalf("expected the gitleaks rule set to load, got %d rules", len(d.Rules))
	}
	ids := map[string]bool{}
	for _, r := range d.Rules {
		if ids[r.ID] {
			t.Errorf("duplicate rule id %s", r.ID)
		}
		ids[r.ID] = true
		if r.Severity == 0 {
			t.Errorf("rule %s has no severity", r.ID)
		}
	}
	for _, id := range []string{"aws-access-token", "private-key", "anthropic-api-key", "groq-api-key", "pii-credit-card"} {
		if !ids[id] {
			t.Errorf("missing rule %s", id)
		}
	}
}

func TestDetectsProviderKeys(t *testing.T) {
	g := fakes.New(1)
	d := newDet(t, Options{})
	pg, pgPass := g.PostgresURL()
	cases := []struct {
		name, text, rule, secret string
	}{
		{"aws", "", "aws-access-token", g.AWSAccessKeyID()},
		{"github", "", "github-pat", g.GitHubPAT()},
		{"anthropic", "", "anthropic-api-key", g.Anthropic()},
		{"openai", "", "openai-api-key", g.OpenAIProject()},
		{"stripe", "", "stripe-access-token", g.Stripe()},
		{"slack", "", "slack-bot-token", g.SlackBot()},
		{"groq", "", "groq-api-key", g.Groq()},
		{"gcp", "", "gcp-api-key", g.GoogleAPIKey()},
		{"jwt", "", "jwt", g.JWT()},
		{"postgres", "DATABASE_URL=" + pg + " npm start", "url-credentials", pgPass},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			text := c.text
			if text == "" {
				text = "please use this key: " + c.secret + "\nthanks"
			}
			ms := detectOne(t, d, text)
			if len(ms) != 1 {
				t.Fatalf("want 1 match, got %d: %+v", len(ms), ruleIDs(ms))
			}
			if ms[0].Rule.ID != c.rule {
				t.Errorf("rule = %s, want %s", ms[0].Rule.ID, c.rule)
			}
			if ms[0].Secret != c.secret {
				t.Errorf("secret span wrong: got len %d want len %d", len(ms[0].Secret), len(c.secret))
			}
			if text[ms[0].Start:ms[0].End] != c.secret {
				t.Error("offsets do not point at the secret")
			}
		})
	}
}

func TestPrivateKey(t *testing.T) {
	g := fakes.New(2)
	d := newDet(t, Options{})
	key := g.PrivateKeyPEM()
	ms := detectOne(t, d, "cat ~/.ssh/id_ec:\n"+key+"\ndone")
	if len(ms) != 1 || ms[0].Rule.ID != "private-key" {
		t.Fatalf("got %v", ruleIDs(ms))
	}
	// Header text is assembled so this file does not itself look like a key.
	header := "-----BEGIN EC PRIVATE" + " KEY-----"
	if !strings.HasPrefix(ms[0].Secret, header) || !strings.HasSuffix(ms[0].Secret, "-----") {
		t.Errorf("unexpected key span")
	}
	if m := Mask(ms[0].Secret, CategorySecret); m != header+"…" {
		t.Errorf("mask = %q", m)
	}
	// Code that merely mentions PEM headers is not a key.
	code := `if strings.HasPrefix(s, "` + header + `") { return parse(s) } // see docs for the matching END EC PRIVATE` + ` KEY----- footer`
	if ms := detectOne(t, d, code); len(ms) != 0 {
		t.Errorf("PEM header mention matched")
	}
}

func TestFalsePositives(t *testing.T) {
	d := newDet(t, Options{PII: true})
	cases := map[string]string{
		"aws docs example":     "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",
		"aws docs secret":      "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"env placeholder":      `OPENAI_API_KEY="${OPENAI_API_KEY}"`,
		"angle placeholder":    "export ANTHROPIC_API_KEY=<your-api-key>",
		"xxx placeholder":      "token: ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
		"url placeholder":      "postgres://user:password@localhost:5432/db",
		"url env var":          "postgres://app:${DB_PASSWORD}@db:5432/app",
		"stripe test card":     "card 4242 4242 4242 4242 exp 12/34",
		"alphabet constant":    `ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"`,
		"identifier":           "api_key_header_name = X_API_KEY_HEADER",
		"file name":            "secret_file = config.production.yaml",
		"already redacted":     "api_key: [REDACTED:openai-api-key]",
		"masked by secretrail": "key sk-ant-api03-…a1F2 leaked",
		"plain prose":          "The token is passed in the Authorization header; rotate the key monthly.",
		"git sha":              "commit 3f2a9d1c8b7e6f5a4d3c2b1a0f9e8d7c6b5a4f3e",
	}
	for name, text := range cases {
		t.Run(name, func(t *testing.T) {
			if ms := detectOne(t, d, text); len(ms) > 0 {
				t.Errorf("unexpected findings %v (masked %s)", ruleIDs(ms), Mask(ms[0].Secret, ms[0].Rule.Category))
			}
		})
	}
}

func TestGenericRuleIsLowConfidence(t *testing.T) {
	g := fakes.New(3)
	d := newDet(t, Options{})
	tok := g.Random("abcdefghijkmnpqrstuvwxyz0123456789", 32)
	ms := detectOne(t, d, `my_service_token = "`+tok+`"`)
	if len(ms) != 1 || ms[0].Rule.ID != "generic-api-key" || !ms[0].Rule.Generic() {
		t.Fatalf("got %v", ruleIDs(ms))
	}
	if ms := detectOne(t, newDet(t, Options{NoGeneric: true}), `my_service_token = "`+tok+`"`); len(ms) != 0 {
		t.Errorf("--no-generic still matched")
	}
}

func TestSpecificRuleWinsOverlap(t *testing.T) {
	g := fakes.New(4)
	d := newDet(t, Options{})
	key := g.GitHubPAT()
	ms := detectOne(t, d, `api_token = "`+key+`"`)
	if len(ms) != 1 || ms[0].Rule.ID != "github-pat" {
		t.Fatalf("got %v", ruleIDs(ms))
	}
}

func TestPII(t *testing.T) {
	g := fakes.New(5)
	card := g.CardNumber()
	spaced := card[:4] + " " + card[4:8] + " " + card[8:12] + " " + card[12:]
	if ms := detectOne(t, newDet(t, Options{}), "card "+spaced); len(ms) != 0 {
		t.Fatalf("PII must be off by default")
	}
	d := newDet(t, Options{PII: true})
	ms := detectOne(t, d, "my card is "+spaced+" exp 01/30")
	if len(ms) != 1 || ms[0].Rule.ID != "pii-credit-card" {
		t.Fatalf("got %v", ruleIDs(ms))
	}
	if m := Mask(ms[0].Secret, CategoryPII); m != "•••• "+card[12:] {
		t.Errorf("mask = %q", m)
	}
	// Luhn failure.
	bad := card[:15] + string('0'+(card[15]-'0'+1)%10)
	if ms := detectOne(t, d, "number "+bad); len(ms) != 0 {
		t.Errorf("Luhn-invalid number matched")
	}
	// IBAN: build one with valid check digits at run time.
	iban := withIBANCheck("GB", "NWBK"+g.Random("0123456789", 14))
	if !validIBAN(iban) {
		t.Errorf("valid IBAN rejected")
	}
	bad = iban[:2] + string('0'+(iban[2]-'0'+1)%10) + iban[3:]
	if validIBAN(bad) {
		t.Errorf("IBAN with wrong check digits accepted")
	}
	if ms := detectOne(t, d, "pay to "+iban+" please"); len(ms) != 1 || ms[0].Rule.ID != "pii-iban" {
		t.Errorf("IBAN not detected: %v", ruleIDs(ms))
	}
}

func TestWindowedScanFindsKeysInLongText(t *testing.T) {
	g := fakes.New(6)
	d := newDet(t, Options{})
	var b strings.Builder
	keys := []string{g.GitHubPAT(), g.Anthropic(), g.AWSAccessKeyID()}
	for i := 0; i < 3000; i++ {
		b.WriteString("lorem ipsum dolor sit amet, key value token pairs follow here.\n")
		if i%1000 == 500 {
			b.WriteString("export K=" + keys[i/1000] + "\n")
		}
	}
	ms := detectOne(t, d, b.String())
	if len(ms) != 3 {
		t.Fatalf("got %d matches %v", len(ms), ruleIDs(ms))
	}
	for i, m := range ms {
		if m.Secret != keys[i] {
			t.Errorf("match %d wrong secret (%s)", i, m.Rule.ID)
		}
	}
}

func TestMaskNeverRevealsMuch(t *testing.T) {
	g := fakes.New(7)
	for n := 4; n < 220; n++ {
		s := g.Random(alnumForTest, n)
		m := Mask(s, CategorySecret)
		visible := strings.ReplaceAll(m, "…", "")
		if len(visible) > n/3 {
			t.Fatalf("len %d: mask reveals %d chars", n, len(visible))
		}
		if strings.Contains(m, s) {
			t.Fatal("mask contains secret")
		}
	}
	if m := Mask("sk-ant-api03-"+g.Random(alnumForTest, 95), CategorySecret); !strings.HasPrefix(m, "sk-ant-api03-…") {
		t.Errorf("provider prefix not kept: %q", m)
	}
}

const alnumForTest = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func TestContextMasksNeighbours(t *testing.T) {
	g := fakes.New(8)
	key := g.GitHubPAT()
	other := g.Random(alnumForTest, 24)
	text := "login admin " + other + " with header 'token " + key + "' at https://x"
	start := strings.Index(text, key)
	ctx := Context([]byte(text), start, start+len(key), Mask(key, CategorySecret), 40)
	if strings.Contains(ctx, key) || strings.Contains(ctx, other) {
		t.Fatalf("context leaks a secret: %q", ctx)
	}
	if !strings.Contains(ctx, "⟦ghp_…") {
		t.Errorf("context missing masked value: %q", ctx)
	}
}

func TestFingerprintStable(t *testing.T) {
	a1, a2, b := Fingerprint("a"), Fingerprint("a"), Fingerprint("b")
	if a1 != a2 || a1 == b || len(a1) != 12 {
		t.Fatal("fingerprint")
	}
}

// withIBANCheck computes ISO 13616 check digits for country+bban.
func withIBANCheck(country, bban string) string {
	for cd := 2; cd <= 98; cd++ {
		c := country + string(rune('0'+cd/10)) + string(rune('0'+cd%10)) + bban
		if validIBAN(c) {
			return c
		}
	}
	return ""
}

func ruleIDs(ms []Match) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Rule.ID)
	}
	return out
}

func BenchmarkDetectProse(b *testing.B) {
	d, _ := New(Options{})
	sc := d.NewScratch()
	text := []byte(strings.Repeat("The quick brown fox reads the API docs and passes the auth token header. ", 2000))
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		d.Detect(text, sc)
	}
}
