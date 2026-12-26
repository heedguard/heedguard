package agents

import (
	"errors"
	"io/fs"
	"strings"
)

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

// stripJSONC removes the comments and trailing commas that VS Code allows
// in its JSON files, leaving strings as they are.
func stripJSONC(b []byte) []byte {
	return stripCommas(stripComments(b))
}

// scanJSON calls other for every byte outside strings, which it copies
// whole; other returns how many bytes it consumed and what to write.
func scanJSON(b []byte, other func(i int) (int, []byte)) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		if b[i] == '"' {
			j := i + 1
			for ; j < len(b) && b[j] != '"'; j++ {
				if b[j] == '\\' {
					j++
				}
			}
			j = min(j+1, len(b))
			out = append(out, b[i:j]...)
			i = j
			continue
		}
		n, w := other(i)
		out = append(out, w...)
		i += n
	}
	return out
}

func stripComments(b []byte) []byte {
	return scanJSON(b, func(i int) (int, []byte) {
		switch {
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '/':
			n := 2
			for i+n < len(b) && b[i+n] != '\n' {
				n++
			}
			return n, nil
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			n := 2
			for i+n+1 < len(b) && (b[i+n] != '*' || b[i+n+1] != '/') {
				n++
			}
			return min(n+2, len(b)-i), []byte{' '}
		}
		return 1, b[i : i+1]
	})
}

func stripCommas(b []byte) []byte {
	return scanJSON(b, func(i int) (int, []byte) {
		if b[i] == ',' {
			j := i + 1
			for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
				j++
			}
			if j < len(b) && (b[j] == '}' || b[j] == ']') {
				return 1, nil
			}
		}
		return 1, b[i : i+1]
	})
}

// codexServers reads the MCP servers of Codex's config.toml: tables
// [mcp_servers.NAME] with command, args and url. Only single-line string
// and string-array values are read; anything else in those tables is left
// out, never guessed.
func codexServers(b []byte) map[string]any {
	out := map[string]any{}
	var cur map[string]any
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			cur = nil
			h := strings.Trim(line, "[] \t")
			name, ok := strings.CutPrefix(h, "mcp_servers.")
			if !ok || strings.Contains(name, ".") && !strings.HasPrefix(name, `"`) {
				continue
			}
			name = strings.Trim(name, `"'`)
			cur = map[string]any{}
			out[name] = cur
			continue
		}
		if cur == nil {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "command", "url":
			if s, ok := tomlString(v); ok {
				cur[k] = s
			}
		case "args":
			if l, ok := tomlStrings(v); ok {
				cur[k] = l
			}
		}
	}
	return out
}

func tomlString(v string) (string, bool) {
	if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
		s := v[1 : len(v)-1]
		if v[0] == '"' && strings.ContainsRune(s, '\\') {
			return "", false // escapes are not read
		}
		return s, true
	}
	return "", false
}

func tomlStrings(v string) ([]any, bool) {
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil, false
	}
	var out []any
	rest := strings.TrimSpace(v[1 : len(v)-1])
	for rest != "" {
		q := rest[0]
		if q != '"' && q != '\'' {
			return nil, false
		}
		end := strings.IndexByte(rest[1:], q)
		if end < 0 {
			return nil, false
		}
		s, ok := tomlString(rest[:end+2])
		if !ok {
			return nil, false
		}
		out = append(out, s)
		rest = strings.TrimSpace(rest[end+2:])
		rest = strings.TrimSpace(strings.TrimPrefix(rest, ","))
	}
	return out, true
}
