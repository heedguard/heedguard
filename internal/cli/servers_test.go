package cli

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/macos"
	"github.com/heedguard/heedguard/internal/remote"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/sshconf"
	"github.com/heedguard/heedguard/internal/store"
)

// fakeDistros serves Debian's dump and change index, Canonical's OVAL
// (the advisories package's fixture) and KEV.
func fakeDistros(t *testing.T) *httptest.Server {
	t.Helper()
	rec := map[string]any{
		"id": "DEBIAN-CVE-2026-1111", "modified": "2026-12-01T10:00:00Z", "aliases": []string{"CVE-2026-1111"},
		"severity": []any{map[string]string{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		"affected": []any{
			map[string]any{"package": map[string]string{"ecosystem": "Debian:13", "name": "openssl"},
				"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "3.5.1-1+deb13u1"}}}}},
			map[string]any{"package": map[string]string{"ecosystem": "Debian:12", "name": "openssl"},
				"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "3.0.17-1~deb12u3"}}}}},
		},
	}
	// The DSA names the CVE in "upstream": one finding with it. An
	// advisory without a fix in the release gives none.
	dsa := map[string]any{"id": "DSA-9000-1", "modified": "2026-12-01T09:00:00Z", "upstream": []string{"CVE-2026-1111", "DEBIAN-CVE-2026-1111"},
		"affected": []any{map[string]any{"package": map[string]string{"ecosystem": "Debian:13", "name": "openssl"},
			"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "3.5.1-1+deb13u1"}}}}}}}
	unfixed := map[string]any{"id": "DEBIAN-CVE-2026-2222", "modified": "2026-12-01T08:00:00Z", "upstream": []string{"CVE-2026-2222"},
		"affected": []any{map[string]any{"package": map[string]string{"ecosystem": "Debian:13", "name": "curl"},
			"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}}}}}}}
	var dump bytes.Buffer
	zw := zip.NewWriter(&dump)
	for id, r := range map[string]any{"DEBIAN-CVE-2026-1111": rec, "DSA-9000-1": dsa, "DEBIAN-CVE-2026-2222": unfixed} {
		w, _ := zw.Create(id + ".json")
		json.NewEncoder(w).Encode(r)
	}
	zw.Close()
	csv := []byte("2026-12-01T10:00:00Z,DEBIAN-CVE-2026-1111\n2026-12-01T09:00:00Z,DSA-9000-1\n2026-12-01T08:00:00Z,DEBIAN-CVE-2026-2222\n")
	ovals := map[string][]byte{}
	for _, f := range []string{"usn", "cve"} {
		name := "com.ubuntu.noble." + f + ".oval.xml.bz2"
		b, err := os.ReadFile(filepath.Join("..", "advisories", "testdata", "oval", name))
		if err != nil {
			t.Fatal(err)
		}
		ovals["/oval/"+name] = b
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Debian/all.zip":
			w.Write(dump.Bytes())
		case "/Debian/modified_id.csv":
			w.Header().Set("ETag", `"1"`)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(csv)-1, len(csv)))
			w.WriteHeader(http.StatusPartialContent)
			w.Write(csv)
		case "/oval/com.ubuntu.noble.usn.oval.xml.bz2", "/oval/com.ubuntu.noble.cve.oval.xml.bz2":
			w.Header().Set("ETag", `"1"`)
			w.Write(ovals[r.URL.Path])
		case "/kev.json":
			json.NewEncoder(w).Encode(map[string]any{"dateReleased": "2026-12-01T00:00:00Z", "count": 0, "vulnerabilities": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func dpkg(name, version, origin string) inventory.Package {
	return inventory.Package{Ecosystem: "dpkg", Name: name, Version: version, Source: "dpkg", Location: inventory.DpkgStatus, Origin: origin}
}

// A server's vulnerable package gives a finding of that server, with its
// package manager's command; a server that cannot be read keeps its
// findings; an upgrade resolves them.
func TestServerFindings(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "d"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	srv := fakeDistros(t)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	oldStore, oldClock, oldUpd, oldEnv, oldResolve, oldRead, oldPrompts := openStore, clock, newUpdater, inventoryEnv, resolveHost, scan.ReadServer, hostPrompts
	t.Cleanup(func() {
		openStore, clock, newUpdater, inventoryEnv, resolveHost, scan.ReadServer, hostPrompts = oldStore, oldClock, oldUpd, oldEnv, oldResolve, oldRead, oldPrompts
	})
	// Manual scans read every server without asking.
	hostPrompts = func(alias string) ([]string, error) {
		t.Errorf("manual scan checked %s for prompts", alias)
		return nil, nil
	}
	openStore = func() (*store.Store, error) { return st, nil }
	clock = func() time.Time { return now }
	newUpdater = func(cache string) *advisories.Updater {
		u := advisories.NewUpdater(cache)
		u.CVEListBase = "" // no list of every CVE
		u.OSVBase, u.KEVURL, u.UbuntuOVALBase, u.Client = srv.URL, srv.URL+"/kev.json", srv.URL+"/oval", srv.Client()
		u.RedHatOVALBase, u.AlpineTrackerBase = srv.URL+"/redhat", srv.URL+"/alpine"
		u.Now = func() time.Time { return now }
		return u
	}
	inventoryEnv = func() (inventory.Env, error) {
		return inventory.Env{Home: filepath.Join(dir, "home"), MacPosture: true}, nil
	}
	// This Mac: the firewall is off and Screen Sharing on.
	firewall := "Firewall is disabled. (State = 0)\n"
	oldMacRun := macos.Run
	t.Cleanup(func() { macos.Run = oldMacRun })
	macos.Run = func(name string, args ...string) ([]byte, error) {
		switch line := name + " " + strings.Join(args, " "); line {
		case "/usr/bin/fdesetup status":
			return []byte("FileVault is On.\n"), nil
		case "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate":
			return []byte(firewall), nil
		case "/usr/sbin/spctl --status":
			return []byte("assessments enabled\n"), nil
		case "/usr/bin/csrutil status":
			return []byte("System Integrity Protection status: enabled.\n"), nil
		case "/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates":
			return []byte("1\n"), nil
		case "/bin/launchctl print system/com.apple.screensharing":
			return []byte("system/com.apple.screensharing = {\n}\n"), nil
		}
		return nil, errors.New("exit status 1")
	}
	resolveHost = func(alias string) (sshconf.Host, error) {
		return sshconf.Host{Alias: alias, HostName: alias, Port: "22"}, nil
	}

	opensslVer, webKernel := "3.5.1-1", "6.8.0-88-generic"
	debDown := false
	reboot := inventory.Check{Rule: "S6", State: inventory.Fail, Path: "/var/run/reboot-required", Fix: "sudo reboot", Detail: "a reboot is pending"}
	scan.ReadServer = func(_ context.Context, alias string) (*inventory.Result, *inventory.Distro, *remote.Error) {
		switch {
		case alias == "pi" && !debDown:
			// openssl's binary is exposed: with a critical advisory, Urgent.
			return &inventory.Result{Packages: []inventory.Package{
				dpkg("libssl3t64", opensslVer, "openssl"), dpkg("openssl", opensslVer, "openssl"), dpkg("curl", "8.14.1-2", "curl"),
			}, Exposure: &inventory.Exposure{Packages: []string{"openssl"}},
				Posture: []inventory.Check{reboot, {Rule: "S2", State: inventory.Unknown, Detail: "/etc/ssh/sshd_config.d/50-cloud-init.conf cannot be read without root"}}}, &inventory.Distro{ID: "raspbian", VersionID: "13", Codename: "trixie", Pretty: "Raspbian 13"}, nil
		case alias == "web":
			return &inventory.Result{Packages: []inventory.Package{
				dpkg("libssh-4", "0.10.6-2", "libssh"), dpkg("zlib1g", "1:1.3.dfsg-3.1ubuntu2.1", "zlib"),
			}, Exposure: &inventory.Exposure{Packages: []string{}, Unattributed: []string{"tcp 80", "tcp 443"}},
				Kernel: webKernel}, &inventory.Distro{ID: "ubuntu", VersionID: "24.04", Codename: "noble", Pretty: "Ubuntu 24.04"}, nil
		}
		return nil, nil, &remote.Error{Kind: remote.Unreachable, Alias: alias}
	}
	run := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := Run(args, &out, &errOut); code != ExitOK {
			t.Fatalf("%v: %d\n%s%s", args, code, out.String(), errOut.String())
		}
		return out.String() + errOut.String()
	}
	for _, a := range []string{"pi", "web", "gone"} {
		run("config", "add-server", a)
	}
	run("config", "add-server", "yubi", "--allow-prompts")
	out := run("scan")
	if !strings.Contains(out, "Could not read gone") || !strings.Contains(out, "Debian:13") || !strings.Contains(out, "Ubuntu:noble") {
		t.Errorf("first scan:\n%s", out)
	}
	now = now.Add(time.Minute) // after the baseline: the findings move the icon
	run("update", "--ecosystems", "Debian:13,Ubuntu:noble")

	doc := readFindings(t, st)
	status := map[string]string{}
	distros := map[string]string{}
	for _, m := range doc.Scan.Machines {
		status[m.ID] = m.Kind + " " + m.Status
		distros[m.ID] = m.Distro
	}
	if distros["pi"] != "Raspbian 13" || distros["web"] != "Ubuntu 24.04" || distros["gone"] != "" || distros["local"] != "" {
		t.Errorf("distributions: %v", distros)
	}
	if doc.Summary.Packages != 5 {
		t.Errorf("packages: %d, want the servers' 5", doc.Summary.Packages)
	}
	if status["pi"] != "server ok" || status["web"] != "server ok" || status["gone"] != "server unreachable" || status["local"] != "mac ok" {
		t.Errorf("machines: %v", status)
	}
	// check knows the servers' advisories, also the one without a fix,
	// which has no finding.
	for _, c := range []struct {
		id   string
		code int
		want string
	}{
		{"CVE-2026-1111", 2, "affected findings [pi]"},
		{"cve-2026-2222", 1, "affected no_fix [pi]"},
		{"CVE-1999-0001", 4, "unknown no_list []"},
	} {
		var o, e bytes.Buffer
		code := Run([]string{"check", "--json", c.id}, &o, &e)
		var d contract.Check
		if err := json.Unmarshal(o.Bytes(), &d); err != nil {
			t.Fatalf("check %s: %v %s", c.id, err, e.String())
		}
		if got := fmt.Sprint(d.Answer.Result, " ", d.Answer.Reason, " ", d.Answer.Machines); code != c.code || got != c.want {
			t.Errorf("check %s: %d %s, want %d %s", c.id, code, got, c.code, c.want)
		}
	}
	deb := findingOf(t, doc, "Debian:13", "openssl")
	if deb.Level != "urgent" || strings.Join(deb.LevelReasons, " ") != "exposed critical" {
		t.Errorf("exposed and critical: %s %v", deb.Level, deb.LevelReasons)
	}
	var ports string
	for _, nv := range doc.NotVerifiable {
		if nv.Check == "exposure:ports" {
			ports += nv.Machine + ": " + nv.Reason + " " + nv.Detail
		}
	}
	if ports != "web: not_attributable tcp 80, tcp 443" {
		t.Errorf("ports apart: %q", ports)
	}
	// Server posture: a finding per failed rule and server, and the
	// rules it could not verify apart.
	var rb contract.Finding
	for _, f := range doc.Findings {
		if f.Kind == "posture" && f.Machine == "pi" {
			rb = f
		}
	}
	if rb.Check != "S6" || rb.Level != "warning" || len(rb.Locations) != 1 || rb.Locations[0].Path != "/var/run/reboot-required" ||
		rb.Locations[0].CommandUnavailable != "sudo reboot (a reboot is pending)" {
		t.Errorf("posture finding: %+v", rb)
	}
	fw := postureOf(t, doc, scan.Local, "C2")
	if fw.Level != "warning" || len(fw.Locations) != 1 || !strings.Contains(fw.Locations[0].CommandUnavailable, "the firewall is off") {
		t.Errorf("Mac firewall: %+v", fw)
	}
	if f := postureOf(t, doc, scan.Local, "C7"); !strings.Contains(f.Locations[0].CommandUnavailable, "Screen Sharing is on") {
		t.Errorf("Mac sharing: %+v", f)
	}
	var unknownS2, macVersion bool
	for _, nv := range doc.NotVerifiable {
		unknownS2 = unknownS2 || nv.Machine == "pi" && nv.Check == "posture:S2" && nv.Reason == "requires_root"
		macVersion = macVersion || nv.Machine == scan.Local && nv.Check == "posture:C6"
	}
	if !macVersion {
		t.Errorf("C6 not verifiable without macOS: %+v", doc.NotVerifiable)
	}
	if !unknownS2 {
		t.Errorf("S2 not verifiable: %+v", doc.NotVerifiable)
	}
	if len(deb.Advisories) != 2 {
		t.Errorf("the DSA and its CVE are one finding: %+v", deb.Advisories)
	}
	if deb.Machine != "pi" || deb.State != findings.Open || len(deb.Locations) != 1 || deb.Locations[0].Machine != "pi" ||
		deb.Locations[0].Command == nil || deb.Locations[0].Command.Text != "sudo apt-get update && sudo apt-get install --only-upgrade 'libssl3t64' 'openssl'" {
		t.Errorf("Debian finding: %+v", deb)
	}
	ubu := findingOf(t, doc, "Ubuntu:noble", "libssh-4")
	if ubu.Machine != "web" || ubu.Locations[0].Command.Text != "sudo apt-get update && sudo apt-get install --only-upgrade 'libssh-4'" {
		t.Errorf("Ubuntu finding: %+v", ubu)
	}
	// The running kernel is older than the notice's fix: no
	// command, a restart into the fixed kernel.
	kern := findingOf(t, doc, "Ubuntu:noble", "linux-running-6.8.0-generic")
	if kern.Machine != "web" || len(kern.Advisories) != 1 || kern.Advisories[0].ID != "USN-8200-1" || kern.Locations[0].Command != nil ||
		!strings.Contains(kern.Locations[0].CommandUnavailable, "restart it into kernel 6.8.0-90") || kern.Locations[0].Version != "6.8.0-88" {
		t.Errorf("kernel finding: %+v", kern)
	}
	for _, f := range doc.Findings {
		if f.Package == "zlib1g" || f.Package == "curl" {
			t.Errorf("not affected, but found: %+v", f)
		}
	}
	var site contract.Site
	for _, s := range doc.Sites {
		if s.ID == deb.Locations[0].Site {
			site = s
		}
	}
	if site.Kind != "server" || site.Machine != "pi" || site.Name != "pi" || site.Command == nil {
		t.Errorf("site: %+v", site)
	}
	var sout bytes.Buffer
	Run([]string{"status"}, &sout, &sout) // 1: something needs attention
	if !strings.Contains(sout.String(), "server pi (/var/lib/dpkg/status)\n  run it on pi: sudo apt-get update && sudo apt-get install --only-upgrade \\\n      'libssl3t64' 'openssl'") {
		t.Errorf("status:\n%s", sout.String())
	}

	// The fixed kernel installed and running: the notice is resolved.
	webKernel = "6.8.0-90-generic"
	now = now.Add(time.Hour)
	run("scan")
	if f := findingOf(t, readFindings(t, st), "Ubuntu:noble", "linux-running-6.8.0-generic"); f.State == findings.Open {
		t.Errorf("kernel fixed and running: %+v", f)
	}

	// The server cannot be read: its finding stays as it was.
	debDown = true
	now = now.Add(time.Hour)
	run("scan")
	if f := findingOf(t, readFindings(t, st), "Debian:13", "openssl"); f.State != findings.Open || f.ID != deb.ID {
		t.Errorf("server down: %+v", f)
	}

	// A scheduled scan leaves out a server that may ask for approval,
	// unless it was allowed, and its finding stays.
	debDown = false
	now = now.Add(time.Hour)
	var asked []string
	hostPrompts = func(alias string) ([]string, error) {
		asked = append(asked, alias)
		if alias == "web" || alias == "yubi" {
			return []string{"its SSH agent is 1Password's, which asks to approve each use"}, nil
		}
		return nil, nil
	}
	var sched bytes.Buffer
	if code := doScan(st, true, true, nil, &sched, &sched); code != ExitOK {
		t.Fatalf("scheduled scan: %d\n%s", code, sched.String())
	}
	if strings.Join(asked, " ") != "gone pi web" {
		t.Errorf("checked for prompts: %q", asked)
	}
	doc = readFindings(t, st)
	status = map[string]string{}
	errs, kinds := map[string]string{}, map[string]string{}
	for _, m := range doc.Scan.Machines {
		status[m.ID], errs[m.ID], kinds[m.ID] = m.Status, m.Error, m.ErrorCode
		if m.ID == "web" && m.Distro != "Ubuntu 24.04" {
			t.Errorf("a skipped server keeps the distribution of its last read: %q", m.Distro)
		}
	}
	if status["web"] != "skipped" || !strings.Contains(errs["web"], "1Password") || !strings.Contains(errs["web"], "heedguard scan") ||
		status["pi"] != "ok" || status["yubi"] != "unreachable" {
		t.Errorf("scheduled machines: %v %v", status, errs)
	}
	if kinds["web"] != "prompts" || kinds["pi"] != "" || kinds["yubi"] != "unreachable" {
		t.Errorf("error kinds: %v", kinds)
	}
	if f := findingOf(t, doc, "Ubuntu:noble", "libssh-4"); f.State != findings.Open || f.ID != ubu.ID {
		t.Errorf("skipped server's finding: %+v", f)
	}
	hostPrompts = func(string) ([]string, error) { return nil, nil }

	// The rule cannot be verified: the finding stays; it passes: resolved.
	reboot.State, firewall = inventory.Unknown, "?\n"
	now = now.Add(time.Hour)
	run("scan")
	if f := postureOf(t, readFindings(t, st), scan.Local, "C2"); f.State != findings.Open || f.ID != fw.ID {
		t.Errorf("C2 unknown: %+v", f)
	}
	if f := postureOf(t, readFindings(t, st), "pi", "S6"); f.State != findings.Open || f.ID != rb.ID {
		t.Errorf("S6 unknown: %+v", f)
	}
	// Checking only that finding reads only its rule or its server.
	reboot.State, firewall = inventory.Pass, "Firewall is enabled. (State = 1)\n"
	finished := now
	now = now.Add(time.Hour)
	run("scan", "--finding", fw.ID)
	doc = readFindings(t, st)
	if f := postureOf(t, doc, scan.Local, "C2"); f.State != findings.Resolved {
		t.Errorf("C2 passes: %+v", f)
	}
	if f := postureOf(t, doc, "pi", "S6"); f.State != findings.Open {
		t.Errorf("S6 was not asked about: %+v", f)
	}
	debDown = true
	var down bytes.Buffer
	if code := Run([]string{"scan", "--finding", rb.ID}, &down, &down); code != ExitError || !strings.Contains(down.String(), "could not read pi") {
		t.Errorf("checking on a server that is down: %d %s", code, down.String())
	}
	debDown = false
	run("scan", "--finding", rb.ID)
	doc = readFindings(t, st)
	for _, m := range doc.Scan.Machines {
		if want, ok := map[string]time.Time{"pi": now, "web": finished}[m.ID]; ok && !m.ScannedAt.Equal(want) {
			t.Errorf("%s was read at %v, want %v", m.ID, m.ScannedAt, want)
		}
	}
	if f := postureOf(t, readFindings(t, st), "pi", "S6"); f.State != findings.Resolved || f.Resolution == nil || f.Resolution.Kind != "config_fixed" {
		t.Errorf("S6 passes: %+v", f)
	}

	// Upgraded: resolved.
	opensslVer = "3.5.1-1+deb13u1"
	now = now.Add(time.Hour)
	run("scan", "--finding", deb.ID)
	if f := findingOf(t, readFindings(t, st), "Debian:13", "openssl"); f.State != findings.Resolved {
		t.Errorf("upgraded: %+v", f)
	}
}

func readFindings(t *testing.T, st *store.Store) *contract.Findings {
	t.Helper()
	doc, err := findings.Read(st)
	if err != nil || doc == nil {
		t.Fatal(err)
	}
	return doc
}

func findingOf(t *testing.T, doc *contract.Findings, eco, pkg string) contract.Finding {
	t.Helper()
	for _, f := range doc.Findings {
		if f.Ecosystem == eco && f.Package == pkg {
			return f
		}
	}
	t.Fatalf("no finding for %s %s", eco, pkg)
	return contract.Finding{}
}

func postureOf(t *testing.T, doc *contract.Findings, machine, rule string) contract.Finding {
	t.Helper()
	for _, f := range doc.Findings {
		if f.Kind == "posture" && f.Machine == machine && f.Check == rule {
			return f
		}
	}
	t.Fatalf("no %s on %s", rule, machine)
	return contract.Finding{}
}
