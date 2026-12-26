package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

// begin and end build the armour of a private key, so this file holds no
// key-shaped literal for secret scanners to flag.
func begin(kind string) string { return "-----BEGIN " + kind + " PRIVATE" + " KEY-----" }
func end(kind string) string   { return "-----END " + kind + " PRIVATE" + " KEY-----" }

// Example tokens of the common formats. None is real: they are built from
// repeated characters with the right shape.
func TestTokens(t *testing.T) {
	r := func(c string, n int) string { return strings.Repeat(c, n) }
	cases := map[string]string{
		"github classic":  "ghp_" + r("A1", 18),
		"github oauth":    "gho_" + r("b2", 18),
		"github fine":     "github_pat_" + r("C3_", 20),
		"gitlab":          "glpat-" + r("x9", 10),
		"aws key id":      "AKIA" + r("Z7", 8),
		"slack bot":       "xoxb-" + r("12345-", 4),
		"slack webhook":   "https://hooks.slack.com/services/T000/B000/" + r("X", 24),
		"stripe":          "sk_live_" + r("4e", 12),
		"google api":      "AIza" + r("Sy", 17) + "D",
		"google oauth":    "ya29." + r("a0", 15),
		"anthropic":       "sk-ant-api03-" + r("Qw", 20),
		"openai":          "sk-proj-" + r("Rt", 20),
		"npm":             "npm_" + r("k8", 18),
		"pypi":            "pypi-AgEIcHlwaS5vcmc" + r("Lm", 30),
		"digitalocean":    "dop_v1_" + r("ab", 32),
		"sendgrid":        "SG." + r("s1", 11) + "." + r("t2", 21),
		"jwt":             "ey" + "J" + r("hb", 6) + ".ey" + "J" + r("zd", 6) + "." + r("sig", 10),
		"private key":     begin("OPENSSH") + "\n" + r("b3", 12) + "\n" + end("OPENSSH"),
		"private key cut": begin("RSA") + "\n" + r("MI", 4),
	}
	for name, secret := range cases {
		line, _ := json.Marshal(map[string]string{"detail": "found " + secret + " in config"})
		out := Bytes(line)
		var back map[string]string
		if err := json.Unmarshal(out, &back); err != nil {
			t.Errorf("%s: invalid JSON after redaction: %s", name, out)
			continue
		}
		if strings.Contains(back["detail"], secret) || strings.Contains(back["detail"], secret[len(secret)-8:]) || !strings.Contains(back["detail"], Mark) {
			t.Errorf("%s: not redacted: %q", name, back["detail"])
		}
	}
}

func TestAssignmentsAndURLs(t *testing.T) {
	for in, want := range map[string]string{
		"password=hunter22x":                             "password=" + Mark,
		"DB_PASSWORD: s3cr3t-value":                      "DB_PASSWORD: " + Mark,
		`{"api_key": "` + strings.Repeat("ab", 6) + `"}`: `{"api_key": "` + Mark + `"}`,
		"export GITHUB_TOKEN=" + strings.Repeat("c4", 6): "export GITHUB_TOKEN=" + Mark,
		"https://deploy:Sup3rS3cret@git.example.com":     "https://deploy:" + Mark + "@git.example.com",
		"postgres://app:pw0rd99@db:5432/app":             "postgres://app:" + Mark + "@db:5432/app",
	} {
		line, _ := json.Marshal(in)
		var got string
		if err := json.Unmarshal(Bytes(line), &got); err != nil || got != want {
			t.Errorf("%q: got %q (%v), want %q", in, got, err, want)
		}
	}
}

// What the log normally carries must come out unchanged.
func TestLeavesOrdinaryValues(t *testing.T) {
	for _, s := range []string{
		"GHSA-8h77-4q3w-gfgv", "CVE-2024-32002", "PYSEC-2021-19", "BREW-git-CVE-2024-32002", "MAL-2025-1234",
		"R-20261211T194400Z", "F-7Q2K9M", "D-ABC123",
		"f3c0d68739f580b5c054f0cf2f163644441e4ca4bf9f2b0086bf73a56a75b35b", // sha256
		"/Users/dev/Developer/app/package-lock.json", "@babel/traverse", "8.0.0-alpha.2",
		"token_count", "tokens: 12", "auth", "https://github.com/heedguard/heedguard",
		"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",
		"skipped_uncomparable", "sk-1", "the password policy changed",
	} {
		line, _ := json.Marshal(s)
		if got := string(Bytes(line)); got != string(line) {
			t.Errorf("%s changed to %s", line, got)
		}
	}
}

// A full match line: 500 not-affected entries, close to the 64 KiB cap.
func BenchmarkLongLine(b *testing.B) {
	var sb strings.Builder
	sb.WriteString(`{"kind":"activity","type":"match","version_not_affected":[`)
	for i := range 500 {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`{"advisory":"GHSA-8h77-4q3w-gfgv","package":"@babel/traverse","version":"7.23.1","affected":">=0 <7.23.2"}`)
	}
	sb.WriteString(`]}`)
	line := []byte(sb.String())
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		Bytes(line)
	}
}
