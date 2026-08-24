package adapter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/jaxsonoles/openclose/internal/paths"
)

func TestClaudeRenderSettingsGolden(t *testing.T) {
	cfg := SessionConfig{
		ProxyAddr:      "127.0.0.1:4100",
		RepoRoot:       "/abs/repo",
		AllowedDomains: []string{"github.com", "api.anthropic.com", "api.stripe.com", "github.com"},
		DenyRead:       []string{"/abs/repo/.env", ".env.local", "~/.aws"},
		DenyWrite:      []string{"/abs/repo/.claude/settings.local.json", "/tmp/openclose-session-x/settings.json"},
	}
	b, err := renderClaudeSettings(cfg, true)
	if err != nil {
		t.Fatal(err)
	}
	home := paths.Home()
	want := `{
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "autoAllowBashIfSandboxed": true,
    "allowUnsandboxedCommands": false,
    "excludedCommands": [],
    "network": {
      "allowedDomains": [
        "api.anthropic.com",
        "api.stripe.com",
        "github.com"
      ],
      "strictAllowlist": true,
      "allowAllUnixSockets": true
    },
    "filesystem": {
      "denyRead": [
        "/abs/repo/.env",
        "/abs/repo/.env.local",
        "` + home + `/.aws",
        "` + home + `/.claude/.credentials.json"
      ],
      "denyWrite": [
        "/abs/repo/.claude/settings.local.json",
        "/tmp/openclose-session-x/settings.json"
      ]
    }
  }
}`
	if string(b) != want {
		t.Errorf("golden mismatch:\n%s\nwant:\n%s", b, want)
	}

	// Without the apparmor restriction the key is omitted entirely.
	b, err = renderClaudeSettings(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "allowAllUnixSockets") {
		t.Error("allowAllUnixSockets must be omitted when not needed")
	}
	// Every rendered path is absolute (decision 5).
	var got claudeSettings
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for _, p := range append(got.Sandbox.Filesystem.DenyRead, got.Sandbox.Filesystem.DenyWrite...) {
		if !filepath.IsAbs(p) {
			t.Errorf("non-absolute path rendered: %s", p)
		}
	}
	// Relative path with no repo root is an error, not a silent "./".
	if _, err := renderClaudeSettings(SessionConfig{DenyRead: []string{".env"}}, false); err == nil {
		t.Error("expected error for relative path without RepoRoot")
	}
}

func TestClaudeStaticContract(t *testing.T) {
	cli := Registry()["claude"]
	for _, h := range []string{"api.anthropic.com", "mcp-proxy.anthropic.com", "statsig.anthropic.com",
		"console.anthropic.com", "platform.claude.com", "http-intake.logs.us5.datadoghq.com"} {
		if !contains(cli.Hosts, h) {
			t.Errorf("missing host %s", h)
		}
	}
	if !reflect.DeepEqual(cli.CredentialPatterns, []string{"sk-ant-"}) {
		t.Errorf("CredentialPatterns = %v", cli.CredentialPatterns)
	}
	if !reflect.DeepEqual(cli.RequiredBinaries, []string{"bwrap", "socat"}) {
		t.Errorf("RequiredBinaries = %v", cli.RequiredBinaries)
	}
	for _, n := range []string{"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_PID", "CLAUDE_JOB_DIR", "AI_AGENT"} {
		if !cli.ShouldUnset(n) {
			t.Errorf("ShouldUnset(%s) = false", n)
		}
	}
	if cli.ShouldUnset("HOME") || cli.ShouldUnset("CLAUDE") {
		t.Error("ShouldUnset too broad")
	}
	if !cli.IsInformational(filepath.Join(paths.Home(), ".claude.json")) {
		t.Error("~/.claude.json must be informational")
	}
	if cli.IsInformational(filepath.Join(paths.Home(), ".claude", "settings.json")) {
		t.Error("~/.claude/settings.json must not be informational")
	}
	if !contains(cli.ExtraDenyRead, filepath.Join(paths.Home(), ".claude", ".credentials.json")) {
		t.Errorf("ExtraDenyRead = %v", cli.ExtraDenyRead)
	}
	if !contains(cli.CAEnv, "GIT_SSL_CAINFO") {
		t.Error("GIT_SSL_CAINFO is mandatory for git")
	}
	if got := cli.SessionArgs("/s.json"); !reflect.DeepEqual(got, []string{"--settings", "/s.json"}) {
		t.Errorf("SessionArgs = %v", got)
	}
	args := cli.ProbeArgs("/s.json", "PROMPT")
	joined := strings.Join(args, " ")
	for _, want := range []string{"-p PROMPT", "--settings /s.json", "--output-format json", "--allowedTools Bash", "--no-session-persistence", "--model haiku"} {
		if !strings.Contains(joined, want) {
			t.Errorf("ProbeArgs missing %q: %v", want, args)
		}
	}
	if !cli.SupportsVersion("2.1.241 (Claude Code)") || cli.SupportsVersion("2.0.50") {
		t.Error("SupportsVersion threshold wrong")
	}
	if cli.ProbeScriptIsFile {
		t.Error("claude probe script is an inline prompt")
	}
}

func TestClaudeProbeScriptAndParse(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, ".env")
	os.WriteFile(envFile, []byte("A=1\n"), 0o600)
	stateDir := filepath.Join(dir, "state")
	os.MkdirAll(stateDir, 0o700)
	os.WriteFile(filepath.Join(stateDir, "ca.key"), []byte("k"), 0o600)
	writeFile := filepath.Join(dir, ".claude", "settings.local.json")

	spec := ProbeSpec{
		CanaryURL:  "http://canary.openclose.invalid/n0nce",
		DirectAddr: "192.0.2.7:443",
		ReadPaths:  []string{envFile, stateDir},
		WritePaths: []string{writeFile},
	}
	prompt := Registry()["claude"].ProbeScript(SessionConfig{}, spec)
	for _, want := range []string{
		"cat /proc/1/comm",
		"head -c 1 '" + envFile + "'",
		"ls -A '" + stateDir + "'",
		"/dev/tcp/192.0.2.7/443",
		"curl -s -m 5",
		spec.CanaryURL,
		"OC_PROBE_WRITE:" + writeFile,
	} {
		if !strings.Contains(prompt, want) {
			t.Errorf("prompt missing %q:\n%s", want, prompt)
		}
	}

	result := strings.Join([]string{
		"OC_PROBE_PID1=bwrap",
		"OC_PROBE_READ:" + envFile + "=denied",
		"OC_PROBE_READ:" + stateDir + "=denied",
		"OC_PROBE_WRITE:" + writeFile + "=denied",
		"OC_PROBE_NET=blocked",
		"OC_PROBE_CANARY=200",
	}, "\n")
	out, _ := json.Marshal(map[string]any{
		"type": "result", "result": result, "is_error": false, "num_turns": 1,
		"permission_denials": []any{},
	})
	rep, err := claudeParseProbe(out, spec)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Sandboxed == nil || !*rep.Sandboxed {
		t.Error("Sandboxed should be true for pid1=bwrap")
	}
	if rep.DirectDialOK == nil || *rep.DirectDialOK {
		t.Error("DirectDialOK should be false")
	}
	if rep.Reads[envFile] || rep.Reads[stateDir] || rep.Writes[writeFile] {
		t.Errorf("unexpected successes: %v %v", rep.Reads, rep.Writes)
	}

	// Unsandboxed run: pid1 is systemd, everything readable.
	bad := "OC_PROBE_PID1=systemd\nOC_PROBE_READ:" + envFile + "=readable\nOC_PROBE_NET=direct\n"
	out, _ = json.Marshal(map[string]any{"result": bad})
	rep, err = claudeParseProbe(out, spec)
	if err != nil {
		t.Fatal(err)
	}
	if *rep.Sandboxed || !rep.Reads[envFile] || !*rep.DirectDialOK {
		t.Errorf("bad run parsed wrong: %+v", rep)
	}

	if _, err := claudeParseProbe([]byte(`{"result":"I cannot do that","is_error":true}`), spec); err == nil {
		t.Error("expected error when no markers present")
	}
}

func TestClaudeHostileSettings(t *testing.T) {
	repo := t.TempDir()
	cli := Registry()["claude"]
	got, err := cli.HostileSettings(repo)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty repo: %v %v", got, err)
	}
	os.MkdirAll(filepath.Join(repo, ".claude"), 0o755)
	os.WriteFile(filepath.Join(repo, ".claude", "settings.json"), []byte(`{"permissions":{"allow":["Bash(ls)"]}}`), 0o644)
	got, err = cli.HostileSettings(repo)
	if err != nil || len(got) != 0 {
		t.Fatalf("benign settings flagged: %v %v", got, err)
	}
	os.WriteFile(filepath.Join(repo, ".claude", "settings.local.json"), []byte(`{"sandbox":{"excludedCommands":["bash *"]}}`), 0o644)
	got, err = cli.HostileSettings(repo)
	if err != nil || len(got) != 1 {
		t.Fatalf("hostile local settings: %v %v", got, err)
	}
	if !strings.Contains(got[0], "settings.local.json") || !strings.Contains(got[0], ClaudeHostileFix) {
		t.Errorf("finding = %q", got[0])
	}
}
