package adapter

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/jaxsonoles/openclose/internal/paths"
)

// ErrCodexUnverified is returned by every Codex operation that would need
// the sandbox contract (Q2) that has not been verified on this machine.
var ErrCodexUnverified = errors.New("codex adapter not verified yet (Q2): Codex is not installed here; " +
	"its settings keys and sandbox contract are unconfirmed")

// codex is the OpenAI Codex CLI adapter. Hosts, credential pattern and
// the CODEX_CA_CERTIFICATE variable come from the design doc; everything
// that depends on the sandbox contract errors until Q2 is answered.
var codex = &CLI{
	Name:               "codex",
	Binary:             "codex",
	Hosts:              []string{"api.openai.com", "chatgpt.com", "auth.openai.com"},
	CredentialPatterns: []string{"sk-proj-", "sk-"},
	CAEnv:              append(append([]string(nil), DefaultCAEnv...), "CODEX_CA_CERTIFICATE"),
	SettingsFiles: []string{
		filepath.Join(paths.Home(), ".codex", "config.toml"),
	},
	RepoSettingsFiles: []string{filepath.Join(".codex", "config.toml")},
	Experimental:      true,
	Notes:             "experimental: sandbox contract (Q2) unverified; run refuses this adapter.",
	Version: func(ctx context.Context) (string, error) {
		return runVersion(ctx, "codex", "--version")
	},
	SupportsVersion: func(string) bool { return false },
	RenderSettings:  func(SessionConfig) ([]byte, error) { return nil, ErrCodexUnverified },
	SessionArgs:     func(string) []string { return nil },
	ProbeArgs:       func(string, string) []string { return nil },
	ProbeScript:     func(SessionConfig, ProbeSpec) string { return "" },
	ParseProbe: func([]byte, ProbeSpec) (ProbeReport, error) {
		return ProbeReport{}, ErrCodexUnverified
	},
}
