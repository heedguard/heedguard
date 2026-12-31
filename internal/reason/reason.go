// Package reason has the sentences of the engine that the app also shows:
// why there is no command, what to change for a posture rule and what could
// not be verified. Each one has a stable code and its arguments in
// order, so that the app says it in its language; here is its English, for
// the CLI. A code's meaning and arguments never change: a new sentence is a
// new code, with its text in the app's String Catalog ("why.<code>").
// npm6_update and gemfile_may_block were notes on a command, no longer
// given: those fixes say their goal instead. Files written before
// may still have them.
package reason

import (
	"errors"
	"fmt"

	"github.com/heedguard/heedguard/internal/contract"
)

// Reason is a code, its arguments and its sentence. It is an error too.
type Reason struct {
	contract.Reason
	Text string
}

func (r Reason) Error() string { return r.Text }

// New is the reason with the code, which must be in Texts.
func New(code string, args ...string) Reason {
	format, ok := Texts[code]
	if !ok {
		panic("reason: unknown code " + code)
	}
	vs := make([]any, len(args))
	for i, a := range args {
		vs[i] = a
	}
	return Reason{contract.Reason{Code: code, Args: args}, fmt.Sprintf(format, vs...)}
}

// From is the reason an error is, or one without a code: only its text.
func From(err error) Reason {
	var r Reason
	if errors.As(err, &r) && r.Text == err.Error() {
		return r
	}
	return Reason{Text: err.Error()}
}

// Texts are the sentences by code. Every verb is %s, in order.
var Texts = map[string]string{
	"and_more":               "and %s more",
	"check_passes":           "the check passes",
	"credentials_unverified": "uninstalled; credential rotation cannot be verified",
	"bad_cask":               "the cask name is not allowed",
	"bad_gem_version":        "the RubyGems version is not allowed",
	"bad_name":               "the %s name is not allowed",
	"bad_package":            "the package name is not allowed",
	"bad_pipx":               "the pipx environment name is not allowed",
	"bad_version":            "the %s version is not allowed",
	"bad_workspace":          "the workspace is not a clean relative path",
	"c1_off":                 "FileVault is off",
	"c1_turning_off":         "FileVault is being turned off",
	"c2_off":                 "the firewall is off",
	"c3_off":                 "Gatekeeper does not check apps",
	"c4_off":                 "System Integrity Protection is off",
	"c4_part":                "part of System Integrity Protection is off",
	"c5_check":               "checking for updates is not automatic",
	"c5_install":             "installing macOS updates is not automatic",
	"c5_responses":           "installing security responses and system files is not automatic",
	"c6_feed":                "SOFA's feed is not downloaded yet: run heedguard update",
	"c6_unsupported":         "macOS %s no longer gets security updates (the supported versions are %s)",
	"c6_version":             "the version of macOS is not known",
	"c7_on":                  "%s is on",
	"c7_on_many":             "%s are on",
	"count_build":            "1 build",
	"count_builds":           "%s builds",
	"count_extensions":       "%s extensions",
	"count_file":             "1 file",
	"count_files":            "%s files",
	"count_gems":             "%s gems",
	"count_mcp":              "%s MCP servers",
	"count_packages":         "%s packages",
	"count_packages_of":      "%s packages of %s",
	"dash":                   "%s starts with '-'",
	"distro_pending":         "no fix published: %s lists it as affected, or is still evaluating it",
	"empty":                  "empty %s",
	"eol":                    "%s %s no longer gets security fixes",
	"eol_move":               "%s %s no longer gets security fixes: move to %s",
	"eol_since":              "%s %s no longer gets security fixes (since %s)",
	"eol_since_move":         "%s %s no longer gets security fixes (since %s): move to %s",
	"idle_repo":              "no activity in this repo since %s",
	"recent":                 "published on %s, so a problem with it may not be known yet; this goes away on %s",
	"recent_script":          "published on %s with a script that runs when it is installed, as hijacked releases often are: unless you need it now, stay on the previous version. This goes away on %s",
	"fix_a1":                 `permissions.defaultMode is "bypassPermissions": set it to "default", "acceptEdits", "plan", "dontAsk" or "auto"`,
	"fix_a2":                 "skipDangerousModePermissionPrompt is true: remove it or set it to false",
	"fix_a3":                 "permissions.allow has %s: remove it or narrow it to a fixed subcommand, such as Bash(npm run test *)",
	"fix_a4":                 "enableAllProjectMcpServers is true: remove it and approve each server with enabledMcpjsonServers",
	"fix_c1":                 "turn on FileVault in System Settings › Privacy & Security › FileVault",
	"fix_c2":                 "turn on the firewall in System Settings › Network › Firewall",
	"fix_c3":                 "turn Gatekeeper back on: sudo spctl --global-enable, then allow apps from the App Store and identified developers in System Settings › Privacy & Security",
	"fix_c4":                 "turn System Integrity Protection back on: start up in Recovery and run csrutil enable",
	"fix_c5":                 "in System Settings › General › Software Update › Automatic Updates, turn on Check for updates, Install macOS updates and Install Security Responses and system files",
	"fix_c6":                 "upgrade to a version of macOS that still gets security updates, in System Settings › General › Software Update",
	"fix_c7":                 "turn off %s in System Settings › General › Sharing if you do not use it",
	"fix_h1":                 "a %s hook downloads and runs code (curl or wget into a shell, or eval): run a script of your own or a fixed command",
	"fix_h2":                 "a %s hook sends its data to http://%s: use https://",
	"fix_k1":                 "marketplace %s (in %s) updates itself (autoUpdate is true): turn it off and update its plugins by hand",
	"fix_k2":                 "marketplace %s (in %s) is fetched over %s: use https://, github or SSH",
	"fix_m1":                 "MCP server %s (in %s) runs %s with %s, whatever was published last: pin an exact version",
	"fix_m2":                 "MCP server %s (in %s) connects to http://%s: use https://",
	"fix_not_comparable":     "the fixed version cannot be compared: %s",
	"fix_s1_apt":             "sudo apt-get install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades",
	"fix_s1_dnf":             "sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer",
	"fix_s2":                 "in %s, before any Include that sets them, set PasswordAuthentication no and KbdInteractiveAuthentication no, then sudo systemctl reload ssh",
	"fix_s3":                 "in %s, before any Include that sets it, set PermitRootLogin no, then sudo systemctl reload ssh",
	"fix_s4_firewalld":       "sudo systemctl enable --now firewalld, after allowing ssh with sudo firewall-cmd --permanent --add-service=ssh",
	"fix_s4_nftables":        "sudo apk add nftables && sudo rc-update add nftables, after allowing ssh in /etc/nftables.nft",
	"fix_s4_ufw":             "sudo ufw allow OpenSSH && sudo ufw enable",
	"fix_s5":                 "bind it to 127.0.0.1 in its configuration, or block the port in the firewall",
	"fix_s6":                 "restart the server when convenient: sudo reboot",
	"fix_s7":                 "upgrade to a supported release of %s",
	"formula_kept":           "%s %s is already installed and only %s is left to remove, but Homebrew keeps it while it is linked, pinned or marked to be kept",
	"folder_moved":           "the version's folder is not where it should be: remove %s by hand",
	"gem_ruby_unknown":       "the Ruby these gems belong to is not known: install %s %s with it",
	"go_binary":              "a built Go binary: rebuild it with the fixed version",
	"go_installer":           "installed with Go's installer: install Go %s from go.dev/dl",
	"go_source_unknown":      "the package the binary was built from is not known",
	"go_stdlib":              "the Go standard library: update Go",
	"go_stdlib_binary":       "built with an affected Go: rebuild it with Go %s or later",
	"go_toolchain":           "a toolchain the go command downloaded for a go.mod: raise the toolchain line of the modules that use it to go%s",
	"installed_version":      "the installed version cannot go in a command: %s",
	"lockfile_ranges":        "%s lockfiles do not record transitive ranges",
	"lockfile_relation":      "the lockfile does not say how it is required",
	"malicious_past":         "malicious, and no longer here: HeedGuard saw it from %s to %s. It may have run: review and rotate the credentials it could reach",
	"malicious_project":      "malicious: remove it from the project with its package manager",
	"malicious_relation":     "malicious; the lockfile does not say whether it is a direct dependency: remove whatever brings it in",
	"malicious_transitive":   "malicious and not a direct dependency: remove whatever brings it in",
	"malicious_via":          "malicious, brought in by %s: remove that dependency or move it to a version without %s",
	"malicious_where":        "malicious: uninstall it where it was installed",
	"mcp_remove":             `no fix published: remove the MCP server "%s" from this file`,
	"needs_root":             "%s cannot be read without root",
	"no_command":             "no command for this location",
	"npm6_update":            "with npm 6, run npm install first: without node_modules, its update changes nothing and gives no error",
	"gemfile_may_block":      "the Gemfile limits %s, which may stop this fix: Bundler then changes nothing and gives no error. Scan again after running it",
	"npm6_regenerate":        "move %s to %s in the lockfile: it fits every declared range, but npm 6 only updates it with node_modules installed, and npm 7 or later rewrites the whole lockfile",
	"gemfile_limits":         "update %s to %s with Bundler; the Gemfile limits %s, which may stop it with no error, so those lines may have to change too",
	"own_no_cask":            "not installed with Homebrew: install HeedGuard %s from heedguard/tap",
	"own_no_release":         "no release is safe to install yet: quit HeedGuard and uninstall it, then see github.com/heedguard/heedguard",
	"unneeded_formula":       "no other formula or app installed with Homebrew needs %s: if you do not use it, you can remove it",
	"unneeded_formula_unrun": "no other formula or app installed with Homebrew needs %s, and your shell history, which goes back to %s, does not have it: if you do not use it, you can remove it",
	"unneeded_formula_used":  "no other formula or app installed with Homebrew needs %s, and your shell history last has it on %s: if you do not use it, you can remove it",
	"unneeded_node":          "Node.js %s is not the default of Volta, and no project or tool found asks for it: you can remove it",
	"unneeded_node_newer":    "Node.js %s is not the default of Volta, no project or tool found asks for it, and %s is installed too: you can remove it",
	"volta_steps":            "install Node.js %s with Volta and remove %s, after moving what uses it to the new release: Volta makes every release it installs the default and pins its tools to it, so the steps depend on this Mac",
	"no_fix":                 "no fix published",
	"no_template":            "no command template for this location",
	"no_template_format":     "no command template for %s",
	"nvm_install":            "installed in an nvm version of node: switch to that version, then npm install -g %s@%s",
	"nvm_uninstall":          "installed in an nvm version of node: switch to that version, then npm uninstall -g %s",
	"other_line":             "no fixed release in the %s line: the first fixed one is %s, in another line",
	"outside_project":        "declared by a project outside this folder (a file: dependency): fix it there",
	"path_backslash":         "path has a backslash",
	"path_control":           "path has a control character",
	"path_empty":             "empty path",
	"path_issue":             "%s",
	"path_long":              "path over %s bytes",
	"path_relative":          "path is not absolute",
	"path_utf8":              "path is not valid UTF-8",
	"python_env":             "installed in a Python environment, not in a lockfile: update it where it was installed",
	"python_envs":            "install Python %s, make again the virtual environments that run on %s and only then remove it: without it they stop working",
	"range":                  "%s %s does not fit a declared range",
	"range_parent":           "%s %s does not fit the range %s declares: it must be updated first",
	"required_by":            "%s %s does not fit what other installed packages ask for (%s): update them together",
	"cargo_incompatible":     "%s %s is not semver-compatible with %s, and Cargo asks for compatible versions unless told otherwise: %s must ask for it first",
	"removed_from":           "removed from %s",
	"run_update":             "run heedguard update",
	"runtime_packages":       "install %s, install again on it the packages you need from %s and only then remove it: they are deleted with it",
	"running_kernel":         "the running kernel: upgrade the server's packages, then restart it into kernel %s or later",
	"s1_dnf":                 "no dnf-automatic timer installs updates",
	"s1_not_installed":       "unattended-upgrades is not installed",
	"s1_off":                 "APT::Periodic::Unattended-Upgrade is off",
	"s1_timer":               "apt-daily-upgrade.timer is not enabled",
	"s1_unsupported":         "no standard way to install updates unattended on this distribution",
	"s2_kbd":                 "KbdInteractiveAuthentication is %s with UsePAM yes",
	"s2_match":               "a Match block sets PasswordAuthentication yes",
	"s3_match":               "a Match block allows root to log in",
	"s4_none":                "no firewall is active on the server; if your provider's firewall filters it, you can mute this",
	"s4_unread":              "neither systemd nor OpenRC could be read",
	"s5_open":                "%s on port %s listens on every interface",
	"s5_unread":              "the listening sockets could not be read",
	"s6_needs_restarting":    "needs-restarting -r says a reboot is pending",
	"s6_pending":             "a reboot is pending",
	"s6_pending_for":         "a reboot is pending, for %s",
	"s6_unsupported":         "this distribution does not say whether a reboot is pending",
	"s7_ended":               "support ended on %s",
	"s7_unknown":             "the release is not in the server's distro-info tables",
	"s7_unsupported":         "no support calendar is read for this distribution",
	"setting_is":             "%s is %s",
	"setting_value":          "%s has an unknown value",
	"sshd_include":           "the files of Include %s were not read",
	"sshd_missing":           "sshd_config was not found",
	"sshd_nested":            "%s includes further files",
	"sshd_not_installed":     "OpenSSH's server is not installed",
	"timers_unread":          "systemd's timers could not be read",
	"tool_answer":            "%s gave an unknown answer",
	"tool_unread":            "%s could not be read: %s",
	"ubuntu_pro":             "the fixed version %s is only in Ubuntu Pro (ESM): attach the server with sudo pro attach, then upgrade %s",
	"unknown_editor":         "unknown editor: uninstall the extension from it",
	"unknown_manager":        "installed by an unknown version manager: install %s",
	"update_app":             "update %s to %s from the app or its website",
	"update_macos":           "update macOS to %s in System Settings › General › Software Update",
	"update_safari":          "update Safari to %s in System Settings › General › Software Update; if it is not offered, this macOS no longer gets Safari's fixes",
	"upgraded_in":            "%s → %s in %s",
	"workspace_run":          "declared in a %s workspace: run %s in that workspace's folder",
}
