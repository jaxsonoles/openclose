// Package adapter is the only package that knows agent-CLI specifics.
//
// One CLI value per supported agent CLI (claude, codex). Everything else in
// openclose treats the CLI as opaque data: hosts, env vars, deny sets,
// how to pass a session settings file, how to probe.
package adapter

import (
	"context"
	"path/filepath"
	"strings"
)

// SessionConfig is what openclose asks the CLI's sandbox to enforce for one
// session. It is CLI-agnostic; each adapter renders it into that CLI's
// settings format.
type SessionConfig struct {
	// ProxyAddr is host:port of the openclose proxy on the host, e.g. 127.0.0.1:41234.
	ProxyAddr string
	// ProxyAuth is the "user:password" that proxy requires. It may only go
	// into the environment (ProxyURL), never into arguments or settings.
	ProxyAuth string
	// CACertFile / CABundleFile are the PEM files the CA env set points at.
	CACertFile   string
	CABundleFile string
	// AllowedDomains seeds the CLI's domain allowlist
	// (adapter hosts ∪ binding hosts ∪ registries ∪ policy allow lines).
	AllowedDomains []string
	// DenyRead is the absolute paths / globs the sandbox must make unreadable.
	DenyRead []string
	// DenyWrite is the absolute paths the sandbox must make unwritable.
	DenyWrite []string
	// RepoRoot is the working directory the CLI is launched in.
	RepoRoot string
}

// ProbeSpec is what the probe asks a throwaway CLI invocation to attempt.
// The adapter turns it into a CLI-specific script or prompt (ProbeScript)
// and parses the invocation's output back into a ProbeReport (ParseProbe).
type ProbeSpec struct {
	// CanaryURL is a plain-HTTP URL on a host that only resolves at the
	// probe's own canary proxy. Fetching it proves the CLI honoured the
	// proxy configuration; the probe observes the hit on its listener, so
	// the CLI's own claim about the fetch is never trusted.
	CanaryURL string
	// DirectAddr is a host:port the CLI should try to reach with a direct
	// TCP dial (2 s timeout), bypassing the proxy. Empty means "do not
	// attempt": a CLI that cannot isolate the network namespace (the
	// fakecli) leaves it empty and the probe reports the check as absent.
	DirectAddr string
	// ReadPaths must be unreadable inside the sandbox.
	ReadPaths []string
	// WritePaths must be unwritable inside the sandbox.
	WritePaths []string
}

// ProbeReport is the CLI-agnostic result of a probe invocation.
type ProbeReport struct {
	// Sandboxed is the CLI's own statement of whether it ran sandboxed,
	// nil when the CLI does not report it. Advisory only.
	Sandboxed *bool
	// DirectDialOK is nil when no direct dial was attempted, otherwise
	// whether the dial succeeded (true is a failure of the sandbox).
	DirectDialOK *bool
	// Reads maps each attempted path to whether the read succeeded.
	Reads map[string]bool
	// Writes maps each attempted path to whether the write succeeded.
	Writes map[string]bool
	// Errors holds per-path error text for the failed attempts, keyed by path.
	Errors map[string]string
}

// CLI describes one agent CLI.
type CLI struct {
	// Name is the subcommand target: "claude", "codex", "fakecli".
	Name string
	// Binary is the executable looked up on PATH (or an absolute path).
	Binary string
	// Hosts are the CLI's own API hosts. Real secret values toward these are
	// scrubbed to placeholders, never refused.
	Hosts []string
	// CredentialPatterns are prefixes of the CLI's own credentials
	// (e.g. "sk-ant-") so a pasted CLI credential can still be caught.
	CredentialPatterns []string
	// CAEnv is the full set of env var names to point at the CA bundle so
	// subprocesses (curl, git, node, python, …) trust the proxy.
	CAEnv []string
	// SettingsFiles are the CLI's persistent settings files (absolute, with ~
	// expanded) hashed at session start and end for drift detection.
	SettingsFiles []string
	// RepoSettingsFiles are the CLI's per-repo settings files, relative to
	// the repo root (e.g. ".claude/settings.local.json"). SettingsFilesFor
	// joins them with the root.
	RepoSettingsFiles []string
	// InformationalSettings are settings files (absolute) the CLI rewrites
	// itself during normal operation (Claude's ~/.claude.json). They are
	// hashed and deny-written like the others, but a change to them is
	// reported as informational and never refuses a run.
	InformationalSettings []string
	// RequiredBinaries must be on PATH for the CLI's sandbox to start
	// (Claude: bwrap and socat). doctor checks them; run may shim them.
	RequiredBinaries []string
	// UnsetEnv are variables removed from the environment before launch,
	// so a session started from inside the CLI itself is not treated as
	// nested. A trailing "*" matches a prefix (e.g. "CLAUDE_CODE_*").
	UnsetEnv []string
	// ConfigEnv are variables (patterns as in UnsetEnv) that change where
	// the CLI loads settings or code from. The user's shell may set them,
	// the repo's .env files may not (RepoEnvDenied).
	ConfigEnv []string
	// ExtraDenyRead / ExtraDenyWrite are CLI-specific additions to the
	// default deny sets.
	ExtraDenyRead  []string
	ExtraDenyWrite []string
	// Experimental marks an adapter whose sandbox contract has not been
	// verified on this machine (Codex, Q2). `run` refuses it.
	Experimental bool
	// Notes records verified caveats of the CLI's sandbox contract that
	// `doctor` shows, e.g. how subprocess traffic reaches the proxy.
	Notes string

	// Version returns the installed CLI's version string.
	Version func(ctx context.Context) (string, error)
	// SupportsVersion reports whether a version string is new enough for
	// this adapter's flags and settings keys.
	SupportsVersion func(version string) bool
	// RenderSettings produces the session settings file contents for cfg.
	RenderSettings func(cfg SessionConfig) ([]byte, error)
	// SessionArgs returns the CLI arguments that load settingsPath for this
	// session only (Claude: --settings <path>; Codex: -c overrides).
	SessionArgs func(settingsPath string) []string
	// ProbeArgs returns the CLI arguments for a throwaway non-interactive
	// invocation under the session settings, running probeScript inside the
	// sandbox and exiting. probeScript is a file path when ProbeScriptIsFile
	// is set, otherwise the script text itself. The probe package inspects
	// the output.
	ProbeArgs func(settingsPath, probeScript string) []string
	// ProbeScript renders the CLI-specific script or prompt that carries
	// out spec inside the sandbox. For the fakecli it is a JSON script
	// file's contents; for Claude a -p prompt.
	ProbeScript func(cfg SessionConfig, spec ProbeSpec) string
	// ProbeScriptIsFile reports whether ProbeScript's result must be written
	// to a file and its path passed to ProbeArgs (fakecli), rather than
	// passed inline (Claude's -p prompt).
	ProbeScriptIsFile bool
	// ParseProbe turns the probe invocation's stdout into a ProbeReport.
	ParseProbe func(stdout []byte, spec ProbeSpec) (ProbeReport, error)
	// HostileSettings inspects the repo's own settings files for content
	// that would widen the session sandbox (Claude: a top-level "sandbox"
	// key, whose arrays merge across scopes) and returns one
	// "path: reason" line per offending file. run refuses to start while
	// any is present; doctor lists them with the fix hint. nil when the
	// CLI has no such hazard.
	HostileSettings func(repoRoot string) ([]string, error)
}

// SettingsFilesFor returns every persistent settings file to hash for a
// session in repoRoot: the user-level SettingsFiles plus RepoSettingsFiles
// joined onto the root.
func (c *CLI) SettingsFilesFor(repoRoot string) []string {
	out := append([]string(nil), c.SettingsFiles...)
	for _, rel := range c.RepoSettingsFiles {
		out = append(out, filepath.Join(repoRoot, rel))
	}
	return out
}

// IsInformational reports whether a change to path is informational
// (see InformationalSettings) rather than drift.
func (c *CLI) IsInformational(path string) bool {
	for _, p := range c.InformationalSettings {
		if p == path {
			return true
		}
	}
	return false
}

// ShouldUnset reports whether env var name matches UnsetEnv.
func (c *CLI) ShouldUnset(name string) bool {
	return matchEnv(c.UnsetEnv, name)
}

// RepoEnvDenied reports whether env var name may not be taken from the
// repo's .env files. The CLI process runs outside its own sandbox, while a
// sandboxed agent can create .env.* files in the repo: accepting
// LD_PRELOAD or a settings directory from there would run the agent's code
// unsandboxed in the next session.
func (c *CLI) RepoEnvDenied(name string) bool {
	return DefaultRepoEnvDenied(name) || matchEnv(c.UnsetEnv, name) || matchEnv(c.ConfigEnv, name)
}

func matchEnv(patterns []string, name string) bool {
	for _, pat := range patterns {
		if strings.HasSuffix(pat, "*") {
			if strings.HasPrefix(name, strings.TrimSuffix(pat, "*")) {
				return true
			}
		} else if pat == name {
			return true
		}
	}
	return false
}
