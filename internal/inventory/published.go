package inventory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Release is one published version of a package.
type Release struct{ Ecosystem, Name, Version string }

const (
	// maxPublishedFile bounds each cache file read.
	maxPublishedFile = 32 << 20
	npmRegistryKey   = "make-fetch-happen:request-cache:https://registry.npmjs.org/"
	cratesIndex      = "index.crates.io-"
)

// Published are the dates of the releases published since a moment, from what
// npm, pnpm, Yarn and Cargo keep on this Mac: no registry is asked, as that would tell it
// what is installed. It is partial: a release with no date here is unknown,
// not old.
//
// A file older than since cannot know of a release newer than that, so only
// the files written after it are read. names are the npm packages of interest:
// pnpm has a file per package, some of megabytes.
func Published(env Env, names map[string]bool, since, now time.Time) map[Release]time.Time {
	out := map[Release]time.Time{}
	add := func(r Release, at time.Time) {
		if at.Before(since) || at.After(now) || r.Name == "" || r.Version == "" {
			return
		}
		// Of two dates, the older: a version is published once.
		if old, ok := out[r]; !ok || at.Before(old) {
			out[r] = at.UTC()
		}
	}
	if env.Home != "" {
		recentFiles(filepath.Join(env.Home, ".npm", "_cacache", "index-v5"), since, nil, func(b []byte) { npmDates(b, add) })
		documentDates(env.Home, names, since, add)
	}
	if env.CargoHome != "" {
		index := filepath.Join(env.CargoHome, "registry", "index")
		dirs, _ := os.ReadDir(index)
		for _, d := range dirs {
			if d.IsDir() && strings.HasPrefix(d.Name(), cratesIndex) {
				recentFiles(filepath.Join(index, d.Name(), ".cache"), since, nil, func(b []byte) { cargoDates(b, add) })
			}
		}
	}
	return out
}

// documentDates reads the documents of packages, with the time of each version,
// that pnpm and Yarn 2 and later keep. Those of registries other than npm's are
// left out. Yarn 1 and Bun keep no date that can be read.
func documentDates(home string, names map[string]bool, since time.Time, add func(Release, time.Time)) {
	type document struct {
		Name string               `json:"name"`
		Time map[string]time.Time `json:"time"`
	}
	dates := func(d document) {
		for v, at := range d.Time {
			if v != "created" && v != "modified" {
				add(Release{"npm", d.Name, v}, at)
			}
		}
	}
	dirs := func(patterns ...string) (out []string) {
		for _, p := range patterns {
			m, _ := filepath.Glob(filepath.Join(home, p))
			out = append(out, m...)
		}
		return out
	}
	for _, dir := range dirs("Library/Caches/pnpm/metadata-f*/registry.npmjs.org") {
		wanted := func(p string) bool {
			rel, err := filepath.Rel(dir, strings.TrimSuffix(p, ".json"))
			return err == nil && names[strings.Replace(rel, "%2f", "/", 1)]
		}
		recentFiles(dir, since, wanted, func(b []byte) {
			var d document
			if json.Unmarshal(b, &d) == nil {
				dates(d)
			}
		})
	}
	for _, dir := range dirs(".yarn/berry/metadata/npm/*/registry.yarnpkg.com", ".yarn/berry/metadata/npm/*/registry.npmjs.org") {
		recentFiles(dir, since, nil, func(b []byte) {
			var d struct{ Metadata document }
			if json.Unmarshal(b, &d) == nil && names[d.Metadata.Name] {
				dates(d.Metadata)
			}
		})
	}
}

func recentFiles(root string, since time.Time, wanted func(path string) bool, read func([]byte)) {
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || wanted != nil && !wanted(p) {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.ModTime().Before(since) || info.Size() > maxPublishedFile {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil {
			read(b)
		}
		return nil
	})
}

// npmDates reads a file of npm's cache index: a line per entry, a hash, a tab
// and its JSON. The registry serves a tarball with the date it was published
// in last-modified.
func npmDates(b []byte, add func(Release, time.Time)) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, maxPublishedFile)
	for sc.Scan() {
		_, doc, ok := bytes.Cut(sc.Bytes(), []byte("\t"))
		if !ok || !bytes.Contains(doc, []byte(".tgz")) {
			continue
		}
		var e struct {
			Key      string `json:"key"`
			Metadata struct {
				Headers map[string]any `json:"resHeaders"`
			} `json:"metadata"`
		}
		if json.Unmarshal(doc, &e) != nil {
			continue
		}
		r, ok := npmTarball(e.Key)
		if !ok {
			continue
		}
		s, _ := e.Metadata.Headers["last-modified"].(string)
		if at, err := http.ParseTime(s); err == nil {
			add(r, at)
		}
	}
}

// npmTarball is the release of …/@scope/name/-/name-1.2.3.tgz.
func npmTarball(key string) (Release, bool) {
	p, ok := strings.CutPrefix(key, npmRegistryKey)
	if !ok {
		return Release{}, false
	}
	name, file, ok := strings.Cut(p, "/-/")
	if !ok {
		return Release{}, false
	}
	name = strings.Replace(strings.Replace(name, "%2f", "/", 1), "%2F", "/", 1)
	version, ok := strings.CutPrefix(file, name[strings.LastIndex(name, "/")+1:]+"-")
	if !ok {
		return Release{}, false
	}
	version, ok = strings.CutSuffix(version, ".tgz")
	return Release{"npm", name, version}, ok && !strings.ContainsAny(version, "/?#")
}

// cargoDates reads a file of Cargo's index cache: after a header, each
// version and its JSON, both ended by a zero byte.
func cargoDates(b []byte, add func(Release, time.Time)) {
	for part := range bytes.SplitSeq(b, []byte{0}) {
		if len(part) == 0 || part[0] != '{' {
			continue
		}
		var e struct {
			Name    string    `json:"name"`
			Version string    `json:"vers"`
			At      time.Time `json:"pubtime"`
		}
		if json.Unmarshal(part, &e) == nil && !e.At.IsZero() {
			add(Release{"crates.io", e.Name, e.Version}, e.At)
		}
	}
}
