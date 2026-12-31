// Package contract holds the types of the files the engine writes and the
// documents it prints with --json. docs/file-formats.md describes them and
// testdata/contract/ has an example of each, read by these tests and by the
// app's (HeedGuardKit).
//
// This package only defines shapes and reads headers. Locking, atomic writes,
// migrations and permissions belong to the packages that write the files.
package contract

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Kinds of document, as in the "kind" field of the header.
const (
	KindFindings  = "findings"
	KindDecisions = "decisions"
	KindConfig    = "config"
	KindState     = "state"
	KindActivity  = "activity"
	KindInventory = "inventory"
	KindCheck     = "check"
	KindProgress  = "progress"
	KindSSHHosts  = "ssh_hosts"
	KindHistory   = "history"
)

// Current schema version of each kind. Bump it only for changes that are not
// additive (docs/file-formats.md, "When the version changes").
var Versions = map[string]int{
	KindFindings:  1,
	KindDecisions: 1,
	KindConfig:    2,
	KindState:     1,
	KindActivity:  1,
	KindInventory: 1,
	KindCheck:     1,
	KindProgress:  1,
	KindSSHHosts:  1,
	KindHistory:   1,
}

// Size limits checked before parsing.
const (
	MaxLargeFile = 64 << 20 // findings.json and inventory documents
	MaxSmallFile = 4 << 20  // the other files
	MaxLogLine   = 64 << 10
)

// Header starts every document and every activity log line.
type Header struct {
	Kind          string `json:"kind"`
	SchemaVersion int    `json:"schema_version"`
}

// ErrUnsupported is returned for a version this build does not understand.
var ErrUnsupported = errors.New("unsupported schema version")

// CheckHeader reads the header of data and checks it is the wanted kind in a
// version this build supports.
func CheckHeader(data []byte, kind string) (Header, error) {
	var h Header
	if err := json.Unmarshal(data, &h); err != nil {
		return h, fmt.Errorf("reading header: %w", err)
	}
	if h.Kind != kind {
		return h, fmt.Errorf("expected a %q document, found %q", kind, h.Kind)
	}
	if h.SchemaVersion < 1 || h.SchemaVersion > Versions[kind] {
		return h, fmt.Errorf("%s version %d: %w (this build reads 1 to %d)", kind, h.SchemaVersion, ErrUnsupported, Versions[kind])
	}
	return h, nil
}

// Command is a fix command built from a template.
type Command struct {
	Template string `json:"template"`
	Text     string `json:"text"`
	Fixes    int    `json:"fixes,omitempty"` // sites only
	// Paste: a text to write in a file, not a shell command, so no site's
	// command includes it.
	Paste bool `json:"paste,omitempty"`
}

// Origin says where a decision or a configuration change came from.
type Origin struct {
	Via         string `json:"via"` // app, cli
	Interactive bool   `json:"interactive"`
}

// NotVerifiable is a check that could not run.
type NotVerifiable struct {
	Machine string `json:"machine,omitempty"` // absent in inventory documents
	Check   string `json:"check"`
	Reason  string `json:"reason"`
	Detail  string `json:"detail,omitempty"`
	// DetailReasons are Detail in codes.
	DetailReasons []Reason `json:"detail_reasons,omitempty"`
}

// Reason is a sentence of the engine as a stable code and its arguments,
// for the app to say it in its language. The codes and their
// English are in internal/reason; the sentence goes beside it, for the CLI
// and for a reader that does not know the code.
type Reason struct {
	Code string   `json:"code"`
	Args []string `json:"args,omitempty"`
}

// Reasons is the list with r, or none when r is empty.
func Reasons(r Reason) []Reason {
	if r.Code == "" {
		return nil
	}
	return []Reason{r}
}

// ---------- findings.json ----------

type Findings struct {
	Header
	EngineVersion string          `json:"engine_version"`
	GeneratedAt   time.Time       `json:"generated_at"`
	Scan          Scan            `json:"scan"`
	Advisories    AdvisoryStatus  `json:"advisories"`
	BaselineAt    *time.Time      `json:"baseline_at,omitempty"`
	Summary       Summary         `json:"summary"`
	Sites         []Site          `json:"sites"`
	Findings      []Finding       `json:"findings"`
	NotVerifiable []NotVerifiable `json:"not_verifiable"`
	// Stale is set only by `heedguard status --json`, at the time of
	// reading: the last scan is over 48 h old or the advisories over 24 h.
	// The engine never writes it to findings.json.
	Stale bool `json:"stale,omitempty"`
}

type Scan struct {
	StartedAt  time.Time        `json:"started_at"`
	FinishedAt time.Time        `json:"finished_at"`
	Machines   []MachineScanned `json:"machines"`
}

type MachineScanned struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"` // mac, server
	ScannedAt time.Time `json:"scanned_at"`
	Packages  int       `json:"packages"`
	Status    string    `json:"status"` // ok, partial, unreachable, skipped
	Error     string    `json:"error,omitempty"`
	// ErrorCode says why a server was not read, for the app to say it in
	// its language with its step: the kinds of internal/remote, and
	// ErrorCodePrompts.
	ErrorCode string `json:"error_code,omitempty"`
	// Distro is a server's PRETTY_NAME, from its last full read.
	Distro string `json:"distro,omitempty"`
}

// ErrorCodePrompts is the ErrorCode of a server a scheduled scan left out
// because connecting may ask for approval.
const ErrorCodePrompts = "prompts"

// ErrorCodePartial is the ErrorCode of a server read only in part.
const ErrorCodePartial = "partial_read"

type AdvisoryStatus struct {
	UpdatedAt time.Time      `json:"updated_at"`
	Sources   []SourceStatus `json:"sources"`
}

type SourceStatus struct {
	Name           string    `json:"name"`
	NewestModified time.Time `json:"newest_modified"`
	Records        int       `json:"records"`
}

type Summary struct {
	Verdict  string `json:"verdict"` // urgent, warning, clear
	Packages int    `json:"packages"`
	Counts   Counts `json:"counts"`
}

type Counts struct {
	Urgent        int `json:"urgent"`
	Warning       int `json:"warning"`
	Info          int `json:"info"`
	NotVerifiable int `json:"not_verifiable"`
	Muted         int `json:"muted"`
	Accepted      int `json:"accepted"`
	Resolved      int `json:"resolved"`
}

type Site struct {
	ID         string   `json:"id"`
	Machine    string   `json:"machine"`
	Kind       string   `json:"kind"` // repo, global, formula, cask, app, system, server
	Path       string   `json:"path"`
	Name       string   `json:"name"`
	Active     *bool    `json:"active,omitempty"`
	Worktrees  []string `json:"worktrees,omitempty"`
	MutedUntil string   `json:"muted_until,omitempty"` // YYYY-MM-DD
	Command    *Command `json:"command,omitempty"`
}

type Finding struct {
	ID              string        `json:"id"`
	Kind            string        `json:"kind"` // advisory, malicious, posture, outdated, eol, recent
	Ecosystem       string        `json:"ecosystem,omitempty"`
	Package         string        `json:"package,omitempty"`
	Check           string        `json:"check,omitempty"`
	Machine         string        `json:"machine,omitempty"`
	Advisories      []AdvisoryRef `json:"advisories,omitempty"`
	Aliases         []string      `json:"aliases"`
	Level           string        `json:"level"`
	LevelReasons    []string      `json:"level_reasons"`
	Severity        *Severity     `json:"severity,omitempty"`
	KEV             *KEV          `json:"kev,omitempty"`
	Fix             *Fix          `json:"fix,omitempty"`
	State           string        `json:"state"`
	Decision        *DecisionRef  `json:"decision,omitempty"`
	New             bool          `json:"new"`
	CountsForIcon   bool          `json:"counts_for_icon"`
	FirstSeen       time.Time     `json:"first_seen"`
	LastSeen        time.Time     `json:"last_seen"`
	ResolvedAt      *time.Time    `json:"resolved_at,omitempty"`
	Resolution      *Resolution   `json:"resolution,omitempty"`
	WithdrawnReason string        `json:"withdrawn_reason,omitempty"`
	// Support is set in an eol finding: the runtime line without support.
	Support *Support `json:"support,omitempty"`
	// Published is set in a recent finding: when the version was.
	Published *time.Time `json:"published,omitempty"`
	Locations []Location `json:"locations"`
}

// Support is a runtime line that no longer gets fixes.
type Support struct {
	Line   string `json:"line"`              // "18", "3.9", "1.22"
	Since  string `json:"since,omitempty"`   // when its support ended
	MoveTo string `json:"move_to,omitempty"` // the line to move to
}

type AdvisoryRef struct {
	ID       string    `json:"id"`
	Source   string    `json:"source"`
	Modified time.Time `json:"modified"`
}

type Severity struct {
	CVSSVector string  `json:"cvss_vector,omitempty"`
	CVSSScore  float64 `json:"cvss_score,omitempty"`
	Text       string  `json:"text,omitempty"`
	From       string  `json:"from,omitempty"`
}

type KEV struct {
	Added string `json:"added"` // YYYY-MM-DD, as CISA publishes it
	// IDs are those of the group in the catalog, sorted.
	IDs []string `json:"ids,omitempty"`
}

type Fix struct {
	Status    string   `json:"status"` // available, none_published, depends_on
	Versions  []string `json:"versions,omitempty"`
	DependsOn string   `json:"depends_on,omitempty"`
}

type DecisionRef struct {
	ID                  string `json:"id"`
	Action              string `json:"action"`
	Until               string `json:"until,omitempty"`
	PendingConfirmation bool   `json:"pending_confirmation,omitempty"`
	// Repo is the path of the muted repo when the decision covers all of it.
	Repo string `json:"repo,omitempty"`
}

type Resolution struct {
	Kind   string `json:"kind"` // upgraded, removed, config_fixed, malicious_uninstalled
	Detail string `json:"detail,omitempty"`
	// DetailReasons are Detail in codes.
	DetailReasons []Reason `json:"detail_reasons,omitempty"`
}

type Location struct {
	Machine string `json:"machine"`
	Site    string `json:"site"`
	Path    string `json:"path"`
	Version string `json:"version,omitempty"`
	// Package and Latest are an outdated cask's or app's name and newest
	// version: one finding lists them all.
	Package string `json:"package,omitempty"`
	Latest  string `json:"latest,omitempty"`
	// Fixed is the version that fixes this location: each installed
	// branch has its own. FixedMajor: it has another major
	// version, the installed one has no fix.
	Fixed      string `json:"fixed,omitempty"`
	FixedMajor bool   `json:"fixed_major,omitempty"`
	// TestData: this location is a test input, though others of the
	// finding may not be.
	TestData           bool     `json:"test_data,omitempty"`
	Relation           string   `json:"relation,omitempty"`
	Scope              string   `json:"scope,omitempty"`
	FixKind            string   `json:"fix_kind"`
	Command            *Command `json:"command,omitempty"`
	CommandUnavailable string   `json:"command_unavailable,omitempty"`
	// UnavailableReasons are CommandUnavailable in codes: what to do and,
	// for posture, then what failed.
	UnavailableReasons []Reason `json:"command_unavailable_reasons,omitempty"`
	// CommandNote is what may keep the command from fixing it, when the
	// command would not say so itself; its codes, beside it. No
	// longer written: such a location has no command, and says its
	// goal instead. Read from files written before.
	CommandNote        string   `json:"command_note,omitempty"`
	CommandNoteReasons []Reason `json:"command_note_reasons,omitempty"`
	// PinnedBy is what installs a runtime's version again after it is
	// removed, or is lost or stops working without it.
	PinnedBy []Pin `json:"pinned_by,omitempty"`
	// Unneeded is set when what is here looks like it could go instead of
	// being updated: a second way out, never the fix.
	Unneeded *Unneeded `json:"unneeded,omitempty"`
	// SeenFrom and SeenUntil (local dates, YYYY-MM-DD) are set in a
	// malicious finding's location where the package is no longer
	// installed: the first and last scans that saw it there.
	SeenFrom  string `json:"seen_from,omitempty"`
	SeenUntil string `json:"seen_until,omitempty"`
	// Install is what the disk says of a malicious npm package that a
	// lockfile of this Mac names, InstallAbsent or InstallScript. Empty when
	// neither is known.
	Install string `json:"install,omitempty"`
	// NamedVersions are the versions the malware reports list, five at
	// most, when Version is not one: they only include it by saying that
	// every version is affected. MoreNamed is how many were left out.
	NamedVersions []string `json:"named_versions,omitempty"`
	MoreNamed     int      `json:"more_named,omitempty"`
}

// Unneeded is what was checked that says so, as a fact and never as "you do
// not use it", and the command that removes it. No command for a repo
// without activity, or when it is the location's own.
type Unneeded struct {
	Text    string   `json:"text"`
	Reasons []Reason `json:"reasons"`
	Command *Command `json:"command,omitempty"`
	// HasPrograms: a formula with programs of its own, so the shell's history
	// can say when it was last used.
	HasPrograms bool `json:"has_programs,omitempty"`
}

// Values of Location.Install.
const (
	// InstallAbsent: there is no copy in the project's folder.
	InstallAbsent = "absent"
	// InstallScript: there is a copy, with an install script that may have
	// run. Whether it did leaves no trace.
	InstallScript = "script"
)

// HistoryEntry is a line of history.jsonl.gz: a version that was installed
// at a place of this Mac and is gone.
type HistoryEntry struct {
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Path      string `json:"path"`
	Source    string `json:"source"`
	Manager   string `json:"manager,omitempty"`
	Owner     string `json:"owner,omitempty"`
	Repo      string `json:"repo,omitempty"`
	SeenFrom  string `json:"seen_from"`
	SeenUntil string `json:"seen_until"`
}

// Pin is something that asks for a runtime's version: a Volta tool (kind
// volta-tool, with its name, version and file), a pnpm tool left from before
// Volta ran pnpm as a package manager (volta-leftover, the same fields) or a
// project (volta-project, its folder). Or that it is the default version of
// another manager (runtime-default, with the manager as its name, the version
// as its file writes it and that file). Or a Python virtual environment that
// runs on it (python-env, its folder), or a package installed inside it
// (runtime-package, with its name, its version when known and its place).
type Pin struct {
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	Path    string `json:"path"`
}

// PinRuntimeDefault is a version manager's default version: the manager
// goes on asking for it once it is removed, so new terminals are left
// without the runtime. Volta's is apart.
const PinRuntimeDefault = "runtime-default"

// PinPythonEnv is a Python virtual environment: it has no interpreter of
// its own, only links to the one it was made with, and stops working when
// that one is removed.
const PinPythonEnv = "python-env"

// PinRuntimePackage is a package installed inside a runtime's folder, which
// goes with it.
const PinRuntimePackage = "runtime-package"

// AsksFor says whether the pin's version names an installed one: "22" and
// "22.22" name 22.22.2.
func (p Pin) AsksFor(version string) bool {
	return version == p.Version || strings.HasPrefix(version, p.Version+".")
}

// ---------- decisions.json ----------

type Decisions struct {
	Header
	UpdatedAt time.Time  `json:"updated_at"`
	Decisions []Decision `json:"decisions"`
}

type Decision struct {
	ID              string     `json:"id"`
	Target          Target     `json:"target"`
	Action          string     `json:"action"` // mute, accept_risk
	Reason          string     `json:"reason"`
	Until           string     `json:"until,omitempty"` // YYYY-MM-DD
	CreatedAt       time.Time  `json:"created_at"`
	LevelAtDecision string     `json:"level_at_decision,omitempty"`
	Origin          Origin     `json:"origin"`
	Status          string     `json:"status"` // active, pending_confirmation, expired, reopened, revoked
	ClosedAt        *time.Time `json:"closed_at,omitempty"`
}

// Target is a finding or a whole repo; exactly one is set.
type Target struct {
	Finding string   `json:"finding,omitempty"`
	Repo    *RepoRef `json:"repo,omitempty"`
}

type RepoRef struct {
	Machine string `json:"machine"`
	Path    string `json:"path"`
}

// ---------- config.json ----------

type Config struct {
	Header
	// WatchedFolders are folders outside home to walk too, such as an
	// external disk: home is walked by default (version 2).
	WatchedFolders []WatchedFolder `json:"watched_folders"`
	// ExcludedFolders are folders never walked, inside home or a watched
	// folder. Adding one hides repos, so it asks for the user.
	ExcludedFolders []string     `json:"excluded_folders"`
	Servers         []Server     `json:"servers"`
	Schedule        Schedule     `json:"schedule"`
	Triage          Triage       `json:"triage"`
	SendToClaude    SendToClaude `json:"send_to_claude"`
	Checks          Checks       `json:"checks"`
	// TestData are folders the user marked as test inputs: their findings
	// do not move the icon, malicious and KEV ones too.
	TestData []string `json:"test_data,omitempty"`
}

// Checks that contact third parties beyond the advisory sources, which
// the user can turn off.
type Checks struct {
	// AppVersions downloads Homebrew's list of casks to find outdated
	// casks and apps.
	AppVersions bool `json:"app_versions"`
	// AllCVEs downloads the list of every CVE, so that check can say what
	// one is about when no advisory matched here names it.
	AllCVEs bool `json:"all_cves"`
	// OwnVersion downloads HeedGuard's list of releases, to say when there
	// is a newer one and when the installed one was withdrawn.
	OwnVersion bool `json:"own_version"`
	// RecentDays is for how long a release is reported as just published; 0
	// turns it off.
	RecentDays int `json:"recent_days"`
	// ShellHistory looks in the shell's history for when what could be
	// removed was last used. nil is on, but nothing is read until the user
	// has been told (the app's first run or its note, or a scan at a
	// terminal), which sets it.
	ShellHistory *bool `json:"shell_history,omitempty"`
}

type WatchedFolder struct {
	Path    string   `json:"path"`
	Exclude []string `json:"exclude,omitempty"`
}

type Server struct {
	// Alias is an alias of ~/.ssh/config or [user@]server[:port], as
	// the user wrote it. It is also the machine's ID in findings.json.
	Alias       string   `json:"alias"`
	Mode        string   `json:"mode"` // agentless, cli
	DeployPaths []string `json:"deploy_paths,omitempty"`
	// AllowPrompts lets scheduled scans read a server whose connection may
	// ask for approval (an agent's dialog, Touch ID, a security key's
	// touch). Without it only manual scans read it.
	AllowPrompts bool `json:"allow_prompts,omitempty"`
}

// SSHHosts is what `heedguard config ssh-hosts --json` prints, for the app's
// "Add server". It is never stored.
type SSHHosts struct {
	Header
	// Aliases are suggestions from the Host lines of the configuration;
	// absent when one server was asked for.
	Aliases []string `json:"aliases,omitempty"`
	// Host is the server asked for, as ssh itself resolves it.
	Host *SSHHost `json:"host,omitempty"`
}

// SSHHost is where ssh connects for a server: an alias of the SSH
// configuration or [user@]server[:port].
type SSHHost struct {
	Alias    string `json:"alias"` // as it was asked
	HostName string `json:"host_name"`
	User     string `json:"user,omitempty"`
	Port     string `json:"port,omitempty"`
	// Via is the proxy it goes through: "ProxyJump bastion".
	Via string `json:"via,omitempty"`
	// Prompts says why connecting may ask for approval, as text.
	Prompts []string `json:"prompts,omitempty"`
	// NotConfigured means nothing in the SSH configuration names it, so ssh
	// takes it as a host name.
	NotConfigured bool `json:"not_configured,omitempty"`
}

// Schedule holds Go durations ("2h").
type Schedule struct {
	AdvisoriesOnPower   string `json:"advisories_on_power"`
	AdvisoriesOnBattery string `json:"advisories_on_battery"`
	Scan                string `json:"scan"`
	// Watch reads what changed between scans.
	Watch bool `json:"watch"`
}

type Triage struct {
	Enabled  bool   `json:"enabled"`
	Model    string `json:"model,omitempty"`
	DailyCap int    `json:"daily_cap,omitempty"` // findings per day
}

// SendToClaude is no longer used: the app only copies the prompt. It stays
// in the file because removing a field needs a new version of the format.
type SendToClaude struct {
	Target string `json:"target"` // desktop, cli, off
}

// ---------- state.json ----------

type State struct {
	Header
	Identities         []Identity  `json:"identities"`
	BaselineAt         *time.Time  `json:"baseline_at,omitempty"`
	AdvisoryWatermarks []Watermark `json:"advisory_watermarks"`
	DecisionsSHA256    string      `json:"decisions_sha256,omitempty"`
	LastScanAt         *time.Time  `json:"last_scan_at,omitempty"`
	LastUpdateAt       *time.Time  `json:"last_update_at,omitempty"`
	// When a scheduled run last tried each task, successful or not
	// (internal/schedule).
	LastScanAttemptAt   *time.Time `json:"last_scan_attempt_at,omitempty"`
	LastUpdateAttemptAt *time.Time `json:"last_update_attempt_at,omitempty"`
	// AdvisoriesAskedAt is when each ecosystem's advisories were last asked
	// for, successfully or not, and AdvisoriesWanted the ecosystems with new
	// packages since then.
	AdvisoriesAskedAt map[string]time.Time `json:"advisories_asked_at,omitempty"`
	AdvisoriesWanted  []string             `json:"advisories_wanted,omitempty"`
	// RejectedAdvisories are advisories left out of the match because their
	// ranges cannot be compared, already logged once each.
	RejectedAdvisories []RejectedAdvisory `json:"rejected_advisories,omitempty"`
}

// RejectedAdvisory is one advisory record, by ID and modification time: a
// new version of the record is logged again.
type RejectedAdvisory struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
}

type Identity struct {
	ID         string    `json:"id"`
	Ecosystem  string    `json:"ecosystem,omitempty"`
	Package    string    `json:"package,omitempty"`
	Check      string    `json:"check,omitempty"`
	Machine    string    `json:"machine,omitempty"`
	Aliases    []string  `json:"aliases"`
	MintedAt   time.Time `json:"minted_at"`
	MintedFrom string    `json:"minted_from"`
	Absorbed   []string  `json:"absorbed,omitempty"`
}

type Watermark struct {
	Name           string    `json:"name"`
	NewestModified time.Time `json:"newest_modified"`
	Records        int       `json:"records"`
	SHA256         string    `json:"sha256"`
	// Drop is a download rejected for having fewer records, while the
	// source stays that way.
	Drop *RecordDrop `json:"drop,omitempty"`
}

// RecordDrop is when a source was first seen with fewer records than the
// copy, and how many it had.
type RecordDrop struct {
	Since   time.Time `json:"since"`
	Records int       `json:"records"`
}

// ---------- activity log ----------

// Activity is one line of the activity log. Only the fields of its Type are
// set (docs/file-formats.md, "Activity log").
type Activity struct {
	Header
	At   time.Time `json:"at"`
	Run  string    `json:"run"`
	Type string    `json:"type"` // scan, reread, update, match, identity, resolution, decision, config, claude, triage, error

	// scan, and reread its changes
	Machines   []ScanMachine `json:"machines,omitempty"`
	DurationMS int64         `json:"duration_ms,omitempty"`
	Changes    *ScanChanges  `json:"changes,omitempty"`
	// update
	Sources []UpdateSource `json:"sources,omitempty"`
	// match
	NewAdvisories      int            `json:"new_advisories,omitempty"`
	NotInstalled       map[string]int `json:"not_installed,omitempty"`
	VersionNotAffected []NotAffected  `json:"version_not_affected,omitempty"`
	Muted              int            `json:"muted,omitempty"`
	Affecting          int            `json:"affecting,omitempty"`
	// resolution and identity
	Finding       string   `json:"finding,omitempty"`
	Findings      []string `json:"findings,omitempty"`   // claude: those of a group
	Resolution    string   `json:"resolution,omitempty"` // upgraded, removed, config_fixed, malicious_uninstalled
	Detail        string   `json:"detail,omitempty"`
	DetailReasons []Reason `json:"detail_reasons,omitempty"` // of a resolution
	// decision and identity
	Decision *Decision `json:"decision,omitempty"`
	Change   string    `json:"change,omitempty"`
	// identity
	From []string `json:"from,omitempty"`
	// config
	Key string `json:"key,omitempty"`
	// config, and decision: who made this change
	Origin *Origin `json:"origin,omitempty"`
	// error
	Source  string `json:"source,omitempty"`
	Check   string `json:"check,omitempty"`
	Message string `json:"message,omitempty"`
}

type ScanMachine struct {
	ID       string `json:"id"`
	Packages int    `json:"packages"`
	Status   string `json:"status"`
	// Error is why it was not read in full, with the step that failed.
	Error string `json:"error,omitempty"`
}

type ScanChanges struct {
	Installed ChangeList `json:"installed"`
	Updated   ChangeList `json:"updated"`
	Removed   ChangeList `json:"removed"`
}

// ChangeList is a count and the first 50 items.
type ChangeList struct {
	Count int      `json:"count"`
	First []string `json:"first,omitempty"`
}

type UpdateSource struct {
	Name           string    `json:"name"`
	Mode           string    `json:"mode"` // full, incremental, unchanged, rejected, error
	RecordsChanged int       `json:"records_changed"`
	Records        int       `json:"records,omitempty"`
	RecordsSkipped int       `json:"records_skipped,omitempty"`
	Bytes          int64     `json:"bytes"`
	NewestModified time.Time `json:"newest_modified"`
	SHA256         string    `json:"sha256,omitempty"`
	Error          string    `json:"error,omitempty"`
	// PhasesMS is how long each phase took, in milliseconds.
	PhasesMS map[string]int64 `json:"phases_ms,omitempty"`
}

type NotAffected struct {
	Advisory string `json:"advisory"`
	Package  string `json:"package"`
	Version  string `json:"version"`
	Affected string `json:"affected"`
}

// ---------- inventory document ----------

type Inventory struct {
	Header
	EngineVersion string             `json:"engine_version"`
	CollectedAt   time.Time          `json:"collected_at"`
	Host          Host               `json:"host"`
	Roots         []InventoryRoot    `json:"roots"`
	Packages      []InventoryPackage `json:"packages"`
	Rejected      []Rejected         `json:"rejected"`
	NotVerifiable []NotVerifiable    `json:"not_verifiable"`
	Errors        []string           `json:"errors,omitempty"`
}

type Host struct {
	Name string `json:"name"`
	OS   OS     `json:"os"`
	Arch string `json:"arch"`
}

type OS struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type InventoryRoot struct {
	Source string `json:"source"`
	Path   string `json:"path"`
	Note   string `json:"note,omitempty"`
}

type InventoryPackage struct {
	Ecosystem string   `json:"ecosystem"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Source    string   `json:"source"`
	Locations []string `json:"locations"`
	Relation  string   `json:"relation,omitempty"`
	Scope     string   `json:"scope,omitempty"`
	Manager   string   `json:"manager,omitempty"`
	Tap       string   `json:"tap,omitempty"`
	Title     string   `json:"title,omitempty"`
	AppKind   string   `json:"app_kind,omitempty"`
}

type Rejected struct {
	Source   string `json:"source"`
	Location string `json:"location"`
	Reason   string `json:"reason"`
}

// ---------- check document ----------

// Check is what `heedguard check --json` prints.
type Check struct {
	Header
	EngineVersion string `json:"engine_version"`
	// Query is what was asked: an advisory ID or alias, or a package.
	Query CheckQuery `json:"query"`
	// Stale is set when the data is out of date or there is no scan yet.
	Stale bool `json:"stale"`
	// ScanAt and AdvisoriesAt say how old the answer is.
	ScanAt       time.Time `json:"scan_at,omitzero"`
	AdvisoriesAt time.Time `json:"advisories_at,omitzero"`
	// Known is, for an advisory, whether the local copy has it; Records
	// are the records that carry it.
	Known   bool          `json:"known"`
	Records []CheckRecord `json:"records"`
	// Installed is, for a package, where the last scan found it.
	Installed []CheckInstall `json:"installed"`
	// Findings are those that cite it, in any state.
	Findings []Finding `json:"findings"`
	// NotVerifiable is, for a package, why its advisories could not be
	// checked.
	NotVerifiable []NotVerifiable `json:"not_verifiable"`
	// Answer sums it up, for an advisory.
	Answer *CheckAnswer `json:"answer,omitempty"`
	// CVE is what the list of every CVE says of one that the copy of
	// advisories does not have. It says nothing about this Mac.
	CVE *CVEInfo `json:"cve,omitempty"`
}

// CVEInfo is what is kept of a CVE's official record: only
// validated fields, never its title or description.
type CVEInfo struct {
	ID        string    `json:"id"` // first: the copy is searched by it
	Rejected  bool      `json:"rejected,omitempty"`
	Published time.Time `json:"published,omitzero"`
	Updated   time.Time `json:"updated,omitzero"`
	// Severity is LOW, MODERATE, HIGH or CRITICAL, from the CVSS score.
	Severity string       `json:"severity,omitempty"`
	Score    float64      `json:"score,omitempty"`
	Products []CVEProduct `json:"products,omitempty"`
	// MoreProducts is how many were left out.
	MoreProducts int `json:"more_products,omitempty"`
}

type CVEProduct struct {
	Vendor  string `json:"vendor,omitempty"`
	Product string `json:"product"`
	// Versions are the affected ones: "1.2.3", "<= 3.2.35" or
	// ">= 11.1.4, < 12.3.5".
	Versions    []string `json:"versions,omitempty"`
	AllVersions bool     `json:"all_versions,omitempty"`
	// MoreVersions: some were left out, or cannot be shown.
	MoreVersions bool `json:"more_versions,omitempty"`
}

// Results of a CheckAnswer.
const (
	AnswerUnknown      = "unknown"      // the local copy does not have it
	AnswerNotAffected  = "not_affected" // nothing read is affected
	AnswerAffected     = "affected"
	AnswerMuted        = "muted"        // it affects, and the user muted it or accepted the risk
	AnswerUndetermined = "undetermined" // known, but this cannot say
)

// CheckAnswer is the one answer to "does this advisory affect me?". It
// never says not_affected over data that is old or that was not read.
type CheckAnswer struct {
	Result string `json:"result"`
	// Reason is, by result:
	//   unknown: not_in_copy; and for a CVE, by the list of all of them:
	//   not_covered (Check.CVE says what it is), rejected (it is
	//   not a vulnerability), not_listed, no_list (not downloaded yet) and
	//   list_off
	//   not_affected: not_installed, version, resolved, withdrawn
	//   affected: findings, no_fix (a server's package without a fix
	//   published, which gives no finding)
	//   muted: muted
	//   undetermined: no_scan, stale, not_read, not_verifiable,
	//   not_comparable, pending_scan
	Reason string `json:"reason"`
	// Machines are those the reason is about: affected, or not read.
	Machines []string `json:"machines,omitempty"`
	// Installed are the packages the advisory names, where it does not
	// affect them, has no fix or cannot be compared.
	Installed []CheckPackage `json:"installed,omitempty"`
	// OnlyFixed are the servers whose distribution publishes only the
	// advisories with a fix, and does not have this one: there it may be
	// pending. Only with not_affected.
	OnlyFixed []string `json:"only_fixed,omitempty"`
}

type CheckPackage struct {
	Machine   string `json:"machine"`
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
}

type CheckQuery struct {
	Type      string `json:"type"` // advisory, package
	Advisory  string `json:"advisory,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Package   string `json:"package,omitempty"`
}

type CheckRecord struct {
	ID        string   `json:"id"`
	Ecosystem string   `json:"ecosystem"`
	Packages  []string `json:"packages"`
	Withdrawn bool     `json:"withdrawn,omitempty"`
}

type CheckInstall struct {
	Machine string `json:"machine"`
	Version string `json:"version"`
	Path    string `json:"path"`
}

// Progress is what a running scan, update or scheduled run is doing, for the
// app's summary line. Each process writes its own file in the
// progress folder and keeps a lock on a file next to it while it runs: a
// file whose lock is free belongs to a process that ended.
type Progress struct {
	Header
	PID       int       `json:"pid"`
	Command   string    `json:"command"` // scan, update, run
	Phase     string    `json:"phase"`   // starting, inventory, servers, advisories, match
	Source    string    `json:"source,omitempty"`
	Done      int       `json:"done,omitempty"`
	Total     int       `json:"total,omitempty"`
	StartedAt time.Time `json:"started_at"`
	PhaseAt   time.Time `json:"phase_at"`
}
