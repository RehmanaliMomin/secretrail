// Package fakes generates synthetic credentials for tests.
//
// Nothing here is a real credential, and no complete credential-shaped
// literal appears in the source: values are assembled at run time from a
// seeded PRNG so that the repository itself never trips secret scanners or
// GitHub push protection.
package fakes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/rand/v2"
	"strings"
)

const (
	upperDigits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alnum       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	alnumDash   = alnum + "_-"
	hexChars    = "0123456789abcdef"
)

// Gen produces deterministic fake secrets.
type Gen struct{ r *rand.Rand }

// New returns a generator seeded with seed.
func New(seed uint64) *Gen { return &Gen{rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} }

// Random returns n characters from alphabet, avoiding long ascending runs
// and repeated characters that secretrail treats as placeholders.
func (g *Gen) Random(alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		for {
			c := alphabet[g.r.IntN(len(alphabet))]
			if i > 0 && (c == b[i-1] || c == b[i-1]+1 || c+1 == b[i-1]) {
				continue
			}
			b[i] = c
			break
		}
	}
	return string(b)
}

func join(parts ...string) string { return strings.Join(parts, "") }

// AWSAccessKeyID returns an AKIA-style key id.
func (g *Gen) AWSAccessKeyID() string { return join("AK", "IA", g.Random(upperDigits, 16)) }

// GitHubPAT returns a classic personal access token.
func (g *Gen) GitHubPAT() string { return join("gh", "p_", g.Random(alnum, 36)) }

// Anthropic returns an Anthropic API key.
func (g *Gen) Anthropic() string {
	return join("sk-", "ant-", "api03-", g.Random(alnumDash, 93), "AA")
}

// OpenAIProject returns an OpenAI project key.
func (g *Gen) OpenAIProject() string {
	return join("sk-", "proj-", g.Random(alnumDash, 74), "T3Blbk", "FJ", g.Random(alnumDash, 74))
}

// Stripe returns a live secret key.
func (g *Gen) Stripe() string { return join("sk", "_live_", g.Random(alnum, 32)) }

// SlackBot returns a bot token.
func (g *Gen) SlackBot() string {
	return join("xo", "xb-", g.Random("0123456789", 12), "-", g.Random("0123456789", 13), "-", g.Random(alnum, 24))
}

// Groq returns a Groq API key.
func (g *Gen) Groq() string { return join("gs", "k_", g.Random(alnum, 52)) }

// GoogleAPIKey returns an AIza key.
func (g *Gen) GoogleAPIKey() string { return join("AI", "za", g.Random(alnumDash, 35)) }

// JWT returns a syntactically valid, unsigned-looking JWT.
func (g *Gen) JWT() string {
	enc := base64.RawURLEncoding
	h := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := enc.EncodeToString([]byte(`{"sub":"` + g.Random(alnum, 12) + `","iat":1767225600}`))
	return h + "." + p + "." + g.Random(alnumDash, 43)
}

// PostgresURL returns a connection string with an embedded password.
func (g *Gen) PostgresURL() (url, password string) {
	password = g.Random(alnum, 18)
	return join("postgres", "://app:", password, "@db.internal.corp:5432/app"), password
}

// PrivateKeyPEM returns a freshly generated EC private key in PEM form.
func (g *Gen) PrivateKeyPEM() string {
	k, err := ecdsa.GenerateKey(elliptic.P256(), cryptoReader{g})
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

// CardNumber returns a Luhn-valid Visa number that is not a public test card.
func (g *Gen) CardNumber() string {
	d := make([]byte, 16)
	d[0] = '4'
	for i := 1; i < 15; i++ {
		d[i] = byte('0' + g.r.IntN(10))
	}
	sum := 0
	for i := 14; i >= 0; i-- {
		n := int(d[i] - '0')
		if (14-i)%2 == 0 {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	d[15] = byte('0' + (10-sum%10)%10)
	return string(d)
}

// Hex returns n random hex characters.
func (g *Gen) Hex(n int) string { return g.Random(hexChars, n) }

type cryptoReader struct{ g *Gen }

func (c cryptoReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(c.g.r.Uint32())
	}
	return len(p), nil
}
