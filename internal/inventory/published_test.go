package inventory

import (
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPublished(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	since := now.Add(-7 * 24 * time.Hour)
	write := func(path, body string, mod time.Time) {
		t.Helper()
		path = filepath.Join(home, path)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(path, mod, mod)
	}
	npm := func(url string, at time.Time) string {
		return "\nhash\t" + `{"key":"make-fetch-happen:request-cache:` + url + `","metadata":{"resHeaders":{"last-modified":"` + at.Format(http.TimeFormat) + `"}}}`
	}
	fresh, old := now.Add(-24*time.Hour), now.Add(-30*24*time.Hour)
	const reg = "https://registry.npmjs.org/"
	write(".npm/_cacache/index-v5/aa/bb/one",
		npm(reg+"plain/-/plain-1.0.0.tgz", fresh)+
			npm(reg+"@scope/pkg/-/pkg-2.0.0-rc.1.tgz", fresh)+
			npm(reg+"@scope%2fenc/-/enc-1.0.0.tgz", fresh)+
			npm(reg+"old/-/old-1.0.0.tgz", old)+
			npm(reg+"future/-/future-1.0.0.tgz", now.Add(time.Hour))+
			npm(reg+"plain", fresh)+ // its document, not a release
			npm(reg+"other/-/different-1.0.0.tgz", fresh)+
			npm("https://npm.example.com/private/-/private-1.0.0.tgz", fresh)+
			"\nhash\t{broken .tgz", now)
	write(".npm/_cacache/index-v5/aa/bb/untouched", npm(reg+"skipped/-/skipped-1.0.0.tgz", fresh), old)
	crate := "\x03\x02\x00\x00\x00etag: \"x\"\x00" +
		"1.0.0\x00" + `{"name":"Krate","vers":"1.0.0","pubtime":"2026-01-01T00:00:00Z"}` + "\x00" +
		"1.0.1\x00" + `{"name":"Krate","vers":"1.0.1","pubtime":"2026-12-27T12:00:00Z"}` + "\x00" +
		"1.0.2\x00" + `{"name":"Krate","vers":"1.0.2"}` + "\x00"
	write(".cargo/registry/index/index.crates.io-abc/.cache/kr/at/krate", crate, now)
	write(".cargo/registry/index/private-abc/.cache/kr/at/krate", crate, now)

	doc := `{"name":"%s","time":{"created":"2026-12-27T12:00:00Z","modified":"2026-12-27T12:00:00Z","3.0.0":"2026-12-27T12:00:00Z","2.0.0":"2026-01-01T00:00:00Z"}}`
	pnpm := "Library/Caches/pnpm/metadata-full-v1.3/"
	write(pnpm+"registry.npmjs.org/@scope/doc.json", fmt.Sprintf(doc, "@scope/doc"), now)
	write(pnpm+"registry.npmjs.org/unwanted.json", fmt.Sprintf(doc, "unwanted"), now)
	write(pnpm+"npm.example.com/private.json", fmt.Sprintf(doc, "private"), now)
	yarn := ".yarn/berry/metadata/npm/abc123/"
	write(yarn+"registry.yarnpkg.com/yarned.json", `{"metadata":`+fmt.Sprintf(doc, "yarned")+`,"etag":"x"}`, now)
	write(yarn+"npm.example.com/private.json", `{"metadata":`+fmt.Sprintf(doc, "private")+`}`, now)
	names := map[string]bool{"@scope/doc": true, "yarned": true, "private": true}

	want := map[Release]time.Time{
		{"npm", "plain", "1.0.0"}:           fresh,
		{"npm", "@scope/pkg", "2.0.0-rc.1"}: fresh,
		{"npm", "@scope/enc", "1.0.0"}:      fresh,
		{"npm", "@scope/doc", "3.0.0"}:      fresh,
		{"npm", "yarned", "3.0.0"}:          fresh,
		{"crates.io", "Krate", "1.0.1"}:     fresh,
	}
	if got := Published(Env{Home: home, CargoHome: filepath.Join(home, ".cargo")}, names, since, now); !maps.EqualFunc(got, want, time.Time.Equal) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if got := Published(Env{Home: filepath.Join(home, "none")}, names, since, now); len(got) != 0 {
		t.Errorf("no caches: %v", got)
	}
}
