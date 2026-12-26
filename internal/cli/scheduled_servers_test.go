package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/activity"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/remote"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/sshconf"
)

// With two servers and one down, the scheduled scan ends in its time,
// keeps the other's data and logs the error with its step; the down
// server's data keeps the time of its last read, and status names it.
func TestScheduledServers(t *testing.T) {
	e := newRunEnv(t)
	oldRead, oldResolve, oldPrompts := scan.ReadServer, resolveHost, hostPrompts
	t.Cleanup(func() { scan.ReadServer, resolveHost, hostPrompts = oldRead, oldResolve, oldPrompts })
	resolveHost = func(alias string) (sshconf.Host, error) {
		return sshconf.Host{Alias: alias, HostName: alias, Port: "22"}, nil
	}
	hostPrompts = func(string) ([]string, error) { return nil, nil }
	down := map[string]bool{"db": true}
	scan.ReadServer = func(ctx context.Context, alias string) (*inventory.Result, *inventory.Distro, *remote.Error) {
		if down[alias] {
			time.Sleep(200 * time.Millisecond) // a connection that times out
			return nil, nil, &remote.Error{Kind: remote.TimedOut, Alias: alias}
		}
		return &inventory.Result{Packages: []inventory.Package{dpkg("curl", "8.14.1-2", "curl"), dpkg("openssl", "3.5.1-1", "openssl")}},
			&inventory.Distro{ID: "debian", VersionID: "13", Codename: "trixie", Pretty: "Debian 13"}, nil
	}
	cli := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		Run(args, &out, &errOut)
		return out.String() + errOut.String()
	}
	cli("config", "add-server", "web")
	cli("config", "add-server", "db")

	start := time.Now()
	_, out, errOut := e.run()
	// Far above what it takes, for a busy machine, and below remote.Timeout.
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("the scheduled run took %s", took)
	}
	if strings.Contains(out+errOut, "db") {
		t.Errorf("a server's failure reached the run's output:\n%s%s", out, errOut)
	}
	f, err := findings.Read(e.st)
	if err != nil || f == nil {
		t.Fatal(err)
	}
	first := e.now
	byID := map[string]int{}
	for i, m := range f.Scan.Machines {
		byID[m.ID] = i
	}
	web, db := f.Scan.Machines[byID["web"]], f.Scan.Machines[byID["db"]]
	if web.Status != "ok" || web.Packages != 2 {
		t.Errorf("web: %+v", web)
	}
	if db.Status != "unreachable" || db.ErrorCode != string(remote.TimedOut) || !strings.Contains(db.Error, "took more than") {
		t.Errorf("db: %+v", db)
	}
	if !hasScanError(t, e, "db", "took more than") {
		t.Error("the activity log has no error for db")
	}

	// The next day web goes down too: its data keeps yesterday's time, and
	// status names both servers.
	down["web"] = true
	e.now = e.now.Add(25 * time.Hour)
	e.run()
	f, _ = findings.Read(e.st)
	for _, m := range f.Scan.Machines {
		if m.Kind == "server" && (m.Status == "ok" || m.ScannedAt.After(first.Add(time.Minute))) {
			t.Errorf("%s: %+v, want its first scan's time", m.ID, m)
		}
	}
	st := cli("status")
	if !strings.Contains(st, "Not read web since") || !strings.Contains(st, "Not read db since") {
		t.Errorf("status:\n%s", st)
	}
	var code bytes.Buffer
	if c := doScan(e.st, true, true, nil, &code, &code); c != ExitOK {
		t.Errorf("scan with every server down: exit %d\n%s", c, code.String())
	}
}

func hasScanError(t *testing.T, e *runEnv, machine, text string) bool {
	t.Helper()
	runs, _, err := activity.Read(e.st, e.now.Add(-48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		for _, l := range r.Lines {
			for _, m := range l.Machines {
				if l.Type == "scan" && m.ID == machine && strings.Contains(m.Error, text) {
					return true
				}
			}
		}
	}
	return false
}
