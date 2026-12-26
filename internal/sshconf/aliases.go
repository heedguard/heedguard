package sshconf

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Limits on what Aliases reads.
const (
	maxConfig  = 1 << 20 // bytes of one file
	maxFiles   = 64
	maxAliases = 500
)

// Glob is filepath.Glob; a seam for tests.
var Glob = filepath.Glob

// Aliases lists the plain names of the Host lines in ~/.ssh/config and the
// files it includes, for "Add server" to suggest them. They are only
// suggestions: whether an alias is configured, and what it means, is always
// Resolve's answer, which is ssh's. Patterns, and an Include with tokens or
// variables, are left out: the user can still type the alias.
func Aliases() []string {
	home, err := Home()
	if err != nil {
		return nil
	}
	dir := filepath.Join(home, ".ssh")
	var out []string
	seen := map[string]bool{}
	var read func(path string)
	read = func(path string) {
		if seen[path] || len(seen) >= maxFiles {
			return
		}
		seen[path] = true
		data, err := ReadFile(path)
		if err != nil || len(data) > maxConfig {
			return
		}
		for line := range strings.Lines(string(data)) {
			key, args := fields(line)
			switch key {
			case "host":
				for _, a := range args {
					if hostRE.MatchString(a) {
						out = append(out, a)
					}
				}
			case "include":
				for _, p := range args {
					switch {
					case strings.ContainsAny(p, "%$"):
						continue
					case strings.HasPrefix(p, "~/"):
						p = filepath.Join(home, p[2:])
					case !filepath.IsAbs(p):
						p = filepath.Join(dir, p)
					}
					files, _ := Glob(p)
					for _, f := range files {
						if fi, err := os.Stat(f); err == nil && fi.Mode().IsRegular() && fi.Size() <= maxConfig {
							read(f)
						}
					}
				}
			}
		}
	}
	read(filepath.Join(dir, "config"))
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), maxAliases)]
}

// fields splits a line of ssh_config into its keyword, in lower case, and
// its arguments: `Host a b`, `Host=a`, `Include "a b"`.
func fields(line string) (string, []string) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return "", nil
	}
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return "", nil
	}
	key := strings.ToLower(line[:i])
	rest := strings.TrimLeft(line[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	var args []string
	var cur strings.Builder
	quoted, any := false, false
	for _, r := range rest {
		switch {
		case r == '"':
			quoted, any = !quoted, true
		case !quoted && (r == ' ' || r == '\t'):
			if any {
				args = append(args, cur.String())
				cur.Reset()
				any = false
			}
		case !quoted && !any && r == '#':
			return key, args
		default:
			cur.WriteRune(r)
			any = true
		}
	}
	if any {
		args = append(args, cur.String())
	}
	return key, args
}
