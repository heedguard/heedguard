// Package redact replaces values shaped like a secret with a mark before the
// engine writes them anywhere. It works on JSON text: every
// pattern stops at a quote or a backslash, so the result stays valid JSON.
package redact

import (
	"bytes"
	"regexp"
)

// Mark replaces each secret.
const Mark = "[redacted]"

// tokens are the formats with a recognisable prefix or shape. Each match is
// replaced whole. A line with none of an expression's hints skips it, which
// keeps long lines cheap.
var tokens = []struct {
	hints []string // a literal every match contains, one of these
	re    *regexp.Regexp
}{
	{[]string{"gh"}, regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,255}`)},                                                // GitHub
	{[]string{"github_pat_"}, regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,255}`)},                                     // GitHub fine-grained
	{[]string{"glpat-"}, regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`)},                                                 // GitLab
	{[]string{"AKIA", "ASIA", "AGPA", "AIDA", "AROA"}, regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b`)}, // AWS access key ID
	{[]string{"xox"}, regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}`)},                                               // Slack
	{[]string{"hooks.slack.com"}, regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/]+`)},                  // Slack webhook
	{[]string{"k_"}, regexp.MustCompile(`\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}`)},                                         // Stripe
	{[]string{"AIza"}, regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`)},                                                      // Google API key
	{[]string{"ya29."}, regexp.MustCompile(`\bya29\.[0-9A-Za-z_-]{20,}`)},                                                  // Google OAuth token
	{[]string{"sk-"}, regexp.MustCompile(`\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}`)},                                        // Anthropic, OpenAI
	{[]string{"npm_"}, regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},                                                      // npm
	{[]string{"pypi-"}, regexp.MustCompile(`\bpypi-[A-Za-z0-9_-]{50,}`)},                                                   // PyPI
	{[]string{"dop_v1_"}, regexp.MustCompile(`\bdop_v1_[a-f0-9]{64}\b`)},                                                   // DigitalOcean
	{[]string{"SG."}, regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`)},                                  // SendGrid
	{[]string{"eyJ"}, regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},               // JWT
	{[]string{"PRIVATE KEY"}, regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[^"\\]|\\.)*?-----END [A-Z ]*PRIVATE KEY-----`)},
	{[]string{"PRIVATE KEY"}, regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[^"\\]|\\.)*`)}, // a key cut short: up to the end of the value
}

// URLs with a password keep the user and lose the password.
var urlPassword = regexp.MustCompile(`(\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@"\\]+:)[^\s/@"\\]+@`)

// secretWords are the words the assignment expression looks for, in lower
// case, so a line without any of them skips it.
var secretWords = [][]byte{[]byte("pass"), []byte("pwd"), []byte("secret"), []byte("token"), []byte("key"), []byte("auth"), []byte("credential")}

// Assignments to a name that says it holds a secret keep the name.
var assignment = regexp.MustCompile(`(?i)(\b[A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|auth|credential|private[_-]?key)[A-Za-z0-9_.-]*(?:\\"|'|)\s*[:=]\s*(?:\\"|')?)([^\s"\\',;&]{6,})`)

// Bytes returns b with every secret replaced.
func Bytes(b []byte) []byte {
	for _, t := range tokens {
		for _, h := range t.hints {
			if bytes.Contains(b, []byte(h)) {
				b = t.re.ReplaceAll(b, []byte(Mark))
				break
			}
		}
	}
	if bytes.Contains(b, []byte("://")) {
		b = urlPassword.ReplaceAll(b, []byte("${1}"+Mark+"@"))
	}
	lower := bytes.ToLower(b)
	for _, w := range secretWords {
		if bytes.Contains(lower, w) {
			return assignment.ReplaceAllFunc(b, func(m []byte) []byte {
				sub := assignment.FindSubmatch(m)
				if bytes.Equal(sub[2], []byte(Mark)) {
					return m
				}
				return append(append([]byte{}, sub[1]...), Mark...)
			})
		}
	}
	return b
}

// String returns s with every secret replaced.
func String(s string) string { return string(Bytes([]byte(s))) }
