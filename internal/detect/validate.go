package detect

import (
	"math/big"
	"strings"
)

var validators = map[string]func(string) bool{
	"luhn": validCard,
	"iban": validIBAN,
	"pem":  validPEMBody,
}

// ruleValidators attaches validators to vendored gitleaks rules by id.
var ruleValidators = map[string]string{
	"private-key": "pem",
}

// validPEMBody checks that the text between a PEM header and footer looks
// like key material (base64, optionally with headers such as Proc-Type) rather
// than source code or prose that merely mentions "BEGIN PRIVATE KEY".
func validPEMBody(s string) bool {
	start := strings.Index(s, "-----\n")
	sep := 6
	if i := strings.Index(s, "-----\\n"); i >= 0 && (start < 0 || i < start) {
		start, sep = i, 7 // escaped newlines, e.g. inside a JSON string
	}
	if start < 0 {
		// Single-line keys: header and body separated by spaces.
		if i := strings.Index(s[5:], "-----"); i >= 0 {
			start, sep = i+5, 5
		} else {
			return false
		}
	}
	end := strings.LastIndex(s, "-----END")
	if end < 0 {
		end = strings.LastIndex(s, "-----")
	}
	if end <= start+sep {
		return false
	}
	body := s[start+sep : end]
	b64, other := 0, 0
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/', c == '=':
			b64++
		case c == '\n', c == '\r', c == ' ', c == '\t', c == '\\':
		default:
			other++
		}
	}
	return b64 >= 64 && other*20 < b64
}

func digitsOnly(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// luhn reports whether a digit string passes the Luhn checksum.
func luhn(d string) bool {
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// Well-known public test card numbers (Stripe, Braintree, Adyen docs...).
// They pass Luhn but are not sensitive, and are everywhere in dev chats.
var testCards = map[string]bool{
	"4242424242424242": true, "4000056655665556": true, "5555555555554444": true,
	"2223003122003222": true, "5200828282828210": true, "5105105105105100": true,
	"378282246310005": true, "371449635398431": true, "6011111111111117": true,
	"6011000990139424": true, "3056930009020004": true, "36227206271667": true,
	"3566002020360505": true, "6200000000000005": true, "4111111111111111": true,
	"4012888888881881": true, "4222222222222": true, "5431111111111111": true,
	"4000000000000002": true, "4000000000009995": true, "4000002500003155": true,
	"4000000000003220": true, "4000000000000077": true, "4000000000000341": true,
	"5454545454545454": true, "4917610000000000": true, "4444333322221111": true,
	"4988438843884305": true, "4166676667666746": true, "4646464646464644": true,
	"6011601160116611": true, "6445644564456445": true, "3530111333300000": true,
	"3566111111111113": true, "30569309025904": true, "38520000023237": true,
	"6011000400000000": true, "4005550000000001": true, "5500000000000004": true,
	"340000000000009": true, "4007000000027": true, "4000000000000010": true,
}

func validCard(s string) bool {
	// Separators, if present, must be used consistently (4-4-4-4 style).
	if strings.ContainsAny(s, " -") {
		sep := " "
		if strings.Contains(s, "-") {
			sep = "-"
		}
		if strings.Contains(s, " ") && strings.Contains(s, "-") {
			return false
		}
		parts := strings.Split(s, sep)
		for _, p := range parts[:len(parts)-1] {
			if len(p) != 4 && !(len(parts) == 3 && (len(p) == 6)) {
				return false
			}
		}
	}
	d := digitsOnly(s)
	if len(d) < 13 || len(d) > 19 || testCards[d] {
		return false
	}
	if strings.Count(d, d[:1]) == len(d) || strings.HasSuffix(d, "00000000") {
		return false
	}
	if !knownIIN(d) {
		return false
	}
	return luhn(d)
}

func knownIIN(d string) bool {
	p2 := int(d[0]-'0')*10 + int(d[1]-'0')
	p4 := p2*100 + int(d[2]-'0')*10 + int(d[3]-'0')
	n := len(d)
	switch {
	case d[0] == '4': // Visa
		return n == 13 || n == 16 || n == 19
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720: // Mastercard
		return n == 16
	case p2 == 34 || p2 == 37: // Amex
		return n == 15
	case p4 == 6011 || p2 == 65 || (p4 >= 6440 && p4 <= 6499): // Discover / RuPay 65
		return n >= 16 && n <= 19
	case p4 >= 3528 && p4 <= 3589: // JCB
		return n >= 16 && n <= 19
	case p2 == 36 || p2 == 38 || (p4 >= 3000 && p4 <= 3059): // Diners
		return n >= 14 && n <= 19
	case p2 == 62: // UnionPay
		return n >= 16 && n <= 19
	case p2 == 60 || p2 == 81 || p2 == 82 || p4/10 == 508: // RuPay
		return n == 16
	}
	return false
}

// ibanLengths maps ISO country codes to their fixed IBAN length.
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
	"BH": 22, "BR": 29, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DK": 18,
	"DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27, "GB": 22,
	"GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22,
	"IL": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LI": 21,
	"LT": 20, "LU": 20, "LV": 21, "MC": 27, "MD": 24, "ME": 22, "MK": 19, "MR": 27,
	"MT": 31, "MU": 30, "NL": 18, "NO": 15, "PK": 24, "PL": 28, "PS": 29, "PT": 25,
	"QA": 29, "RO": 24, "RS": 22, "SA": 24, "SE": 24, "SI": 19, "SK": 24, "SM": 27,
	"TN": 24, "TR": 26, "UA": 29, "VG": 24, "XK": 20,
}

// Documentation IBANs that pass the checksum.
var testIBANs = map[string]bool{
	"GB82WEST12345698765432": true, "DE89370400440532013000": true,
	"GB29NWBK60161331926819": true, "FR1420041010050500013M02606": true,
	"NL91ABNA0417164300": true, "BE68539007547034": true, "CH9300762011623852957": true,
	"ES9121000418450200051332": true, "IT60X0542811101000000123456": true,
	"GB33BUKB20201555555555": true, "DE75512108001245126199": true,
}

func validIBAN(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	if len(s) < 15 {
		return false
	}
	want, ok := ibanLengths[s[:2]]
	if !ok || want != len(s) || testIBANs[s] {
		return false
	}
	re := s[4:] + s[:4]
	var b strings.Builder
	for i := 0; i < len(re); i++ {
		c := re[i]
		switch {
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			b.WriteString(itoa(int(c-'A') + 10))
		default:
			return false
		}
	}
	n, ok := new(big.Int).SetString(b.String(), 10)
	if !ok {
		return false
	}
	return new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

func itoa(n int) string {
	return string([]byte{byte('0' + n/10), byte('0' + n%10)})
}
