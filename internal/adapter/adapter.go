// Package adapter is the only package that knows agent-CLI specifics.
//
// One CLI value per supported agent CLI (claude, codex). Everything else in
// openclose treats the CLI as opaque data: hosts, env vars, deny sets,
// how to pass a session settings file, how to probe.
package adapter

import "context"

// SessionConfig is what openclose asks the CLI's sandbox to enforce for one
// session. It is CLI-agnostic; each adapter renders it into that CLI's
// settings format.
type SessionConfig struct {
	// ProxyAddr is host:port of the openclose proxy on the host, e.g. 127.0.0.1:41234.
	ProxyAddr string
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
	// ExtraDenyRead / ExtraDenyWrite are CLI-specific additions to the
	// default deny sets.
	ExtraDenyRead  []string
	ExtraDenyWrite []string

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
	// sandbox and exiting. The probe package inspects the output.
	ProbeArgs func(settingsPath, probeScript string) []string
}
