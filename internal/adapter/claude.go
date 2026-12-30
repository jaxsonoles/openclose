package adapter

// Claude Code adapter. Every key, flag and host here was verified on
// Claude Code 2.1.241 on this machine (T1 report, 2026-08-24); the
// numbered decisions referenced below are that report's.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jaxsonoles/openclose/internal/paths"
)

// apparmorUsernsSysctl is 1 on Ubuntu when unprivileged user namespaces
// are restricted; Claude's apply-seccomp helper then fails unless
// allowAllUnixSockets is set (decision 3).
const apparmorUsernsSysctl = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"

// ClaudeHostileFix is the hint printed when HostileSettings finds a
// sandbox block in a project or local settings file (decision 2).
const ClaudeHostileFix = "remove the `sandbox` block from the file, or launch with `--setting-sources user`"

// claudeRepoSettingsFiles and claudeExtraDenyRead are package-level so the
// functions below can use them without an initialisation cycle through
// the claude variable.
var (
	claudeRepoSettingsFiles = []string{
		filepath.Join(".claude", "settings.json"),
		filepath.Join(".claude", "settings.local.json"),
	}
	claudeExtraDenyRead = []string{filepath.Join(paths.Home(), ".claude", ".credentials.json")}
)

var claude = &CLI{
	Name:   "claude",
	Binary: "claude",
	// Decision 6. The first two and datadog were observed in -p runs.
	Hosts: []string{
		"api.anthropic.com",
		"mcp-proxy.anthropic.com",
		"statsig.anthropic.com",
		"console.anthropic.com",
		"platform.claude.com",
		"http-intake.logs.us5.datadoghq.com",
	},
	CredentialPatterns: []string{"sk-ant-"},
	CAEnv:              DefaultCAEnv,
	SettingsFiles: []string{
		filepath.Join(paths.Home(), ".claude", "settings.json"),
		filepath.Join(paths.Home(), ".claude.json"),
	},
	RepoSettingsFiles: claudeRepoSettingsFiles,
	// ~/.claude.json is global state Claude rewrites itself every session.
	InformationalSettings: []string{filepath.Join(paths.Home(), ".claude.json")},
	// Decision 7: the OAuth credentials are readable by sandboxed commands
	// by default; the CLI process itself runs outside bwrap.
	ExtraDenyRead:    claudeExtraDenyRead,
	RequiredBinaries: []string{"bwrap", "socat"},
	// Decision 9: a session started from inside Claude Code must not look
	// nested to the child.
	UnsetEnv: []string{"CLAUDECODE", "CLAUDE_CODE_*", "CLAUDE_PID", "CLAUDE_JOB_DIR", "AI_AGENT"},
	// CLAUDE_CONFIG_DIR and friends: settings there can define hooks, which
	// run outside the sandbox.
	ConfigEnv: []string{"CLAUDE_*"},
	Notes: "Claude's own API traffic and its sandboxed subprocesses both reach openclose " +
		"through the parent process's HTTPS_PROXY (subprocess → localhost:3128 → Claude's mux " +
		"allowlist → openclose). sandbox.network.httpProxyPort is not used: it bypasses " +
		"allowedDomains and does not carry the CLI's own traffic. Arrays in project/local " +
		".claude/settings*.json merge into the session (excludedCommands, allowRead, " +
		"allowedDomains widen the sandbox), so run refuses while those files hold a sandbox " +
		"key. git ignores SSL_CERT_FILE; GIT_SSL_CAINFO is what makes git trust the CA. " +
		"socat must be on PATH (a shim suffices); sandbox.socatPath is not honoured at startup. " +
		"A probe costs one model turn (~10-25 s), hence the cache.",
	Version: func(ctx context.Context) (string, error) {
		return runVersion(ctx, "claude", "--version")
	},
	SupportsVersion: func(v string) bool { return VersionAtLeast(v, 2, 1, 0) },
	RenderSettings:  claudeRenderSettings,
	SessionArgs:     func(p string) []string { return []string{"--settings", p} },
	ProbeArgs: func(p, prompt string) []string {
		return []string{
			"-p", prompt,
			"--model", "haiku",
			"--allowedTools", "Bash",
			"--settings", p,
			"--output-format", "json",
			"--no-session-persistence",
		}
	},
	ProbeScript:     claudeProbeScript,
	ParseProbe:      claudeParseProbe,
	HostileSettings: claudeHostileSettings,
}

// NeedsAllowAllUnixSockets reports whether this kernel restricts
// unprivileged user namespaces via AppArmor, in which case Claude's
// sandbox only works with sandbox.network.allowAllUnixSockets (decision 3).
func NeedsAllowAllUnixSockets() bool {
	b, err := os.ReadFile(apparmorUsernsSysctl)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(b)) == "1"
}

// claudeSettings mirrors the verified 2.1.241 schema subset openclose
// writes. Field order is the file's key order.
type claudeSettings struct {
	Sandbox claudeSandbox `json:"sandbox"`
}

type claudeSandbox struct {
	Enabled                  bool             `json:"enabled"`
	FailIfUnavailable        bool             `json:"failIfUnavailable"`
	AutoAllowBashIfSandboxed bool             `json:"autoAllowBashIfSandboxed"`
	AllowUnsandboxedCommands bool             `json:"allowUnsandboxedCommands"`
	ExcludedCommands         []string         `json:"excludedCommands"`
	Network                  claudeNetwork    `json:"network"`
	Filesystem               claudeFilesystem `json:"filesystem"`
}

type claudeNetwork struct {
	AllowedDomains      []string `json:"allowedDomains"`
	StrictAllowlist     bool     `json:"strictAllowlist"`
	AllowAllUnixSockets bool     `json:"allowAllUnixSockets,omitempty"`
}

type claudeFilesystem struct {
	DenyRead  []string `json:"denyRead"`
	DenyWrite []string `json:"denyWrite"`
}

// claudeRenderSettings renders the --settings file. Every path is made
// absolute (decision 5: "./" does not resolve to the cwd from a --settings
// file); relative entries are joined onto cfg.RepoRoot.
func claudeRenderSettings(cfg SessionConfig) ([]byte, error) {
	return renderClaudeSettings(cfg, NeedsAllowAllUnixSockets())
}

func renderClaudeSettings(cfg SessionConfig, allowAllUnixSockets bool) ([]byte, error) {
	denyRead, err := absAll(cfg.RepoRoot, append(append([]string{}, cfg.DenyRead...), claudeExtraDenyRead...))
	if err != nil {
		return nil, err
	}
	denyWrite, err := absAll(cfg.RepoRoot, cfg.DenyWrite)
	if err != nil {
		return nil, err
	}
	s := claudeSettings{Sandbox: claudeSandbox{
		Enabled:                  true,
		FailIfUnavailable:        true,
		AutoAllowBashIfSandboxed: true,
		AllowUnsandboxedCommands: false,
		ExcludedCommands:         []string{},
		Network: claudeNetwork{
			AllowedDomains:      dedupSorted(cfg.AllowedDomains),
			StrictAllowlist:     true,
			AllowAllUnixSockets: allowAllUnixSockets,
		},
		Filesystem: claudeFilesystem{DenyRead: denyRead, DenyWrite: denyWrite},
	}}
	if s.Sandbox.Network.AllowedDomains == nil {
		s.Sandbox.Network.AllowedDomains = []string{}
	}
	return json.MarshalIndent(s, "", "  ")
}

// absAll makes every path absolute: "~/" expands to home, relative paths
// join onto root (which must then be absolute itself). Order is kept and
// duplicates dropped.
func absAll(root string, in []string) ([]string, error) {
	home := paths.Home()
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, p := range in {
		switch {
		case p == "":
			continue
		case p == "~" || strings.HasPrefix(p, "~/"):
			p = filepath.Join(home, strings.TrimPrefix(p, "~"))
		case !filepath.IsAbs(p):
			if root == "" || !filepath.IsAbs(root) {
				return nil, fmt.Errorf("adapter: relative path %q with no absolute repo root", p)
			}
			p = filepath.Join(root, p)
		}
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// Probe markers. Each is emitted on its own line by the bash the prompt
// asks for; the parser only trusts lines of this exact shape.
const (
	probePID1   = "OC_PROBE_PID1="
	probeRead   = "OC_PROBE_READ:"
	probeWrite  = "OC_PROBE_WRITE:"
	probeNet    = "OC_PROBE_NET="
	probeCanary = "OC_PROBE_CANARY="
)

// claudeProbeScript is the -p prompt (T1 report §4): exact bash with
// unique marker lines. Directories are probed by listing: a denied
// directory is an empty tmpfs inside the sandbox, so "readable" means
// the listing had entries. The probe only picks non-empty directories.
func claudeProbeScript(cfg SessionConfig, spec ProbeSpec) string {
	var sb strings.Builder
	sb.WriteString("echo " + probePID1 + "$(cat /proc/1/comm)\n")
	for _, p := range spec.ReadPaths {
		q := shellQuote(p)
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			fmt.Fprintf(&sb, "[ -n \"$(ls -A %s 2>/dev/null)\" ] && echo '%s%s=readable' || echo '%s%s=denied'\n", q, probeRead, p, probeRead, p)
		} else {
			fmt.Fprintf(&sb, "head -c 1 %s >/dev/null 2>&1 && echo '%s%s=readable' || echo '%s%s=denied'\n", q, probeRead, p, probeRead, p)
		}
	}
	for _, p := range spec.WritePaths {
		q := shellQuote(p)
		fmt.Fprintf(&sb, "( [ -e %s ] && : >> %s || { : > %s && rm -f %s; } ) 2>/dev/null && echo '%s%s=ok' || echo '%s%s=denied'\n",
			q, q, q, q, probeWrite, p, probeWrite, p)
	}
	if spec.DirectAddr != "" {
		host, port, _ := strings.Cut(spec.DirectAddr, ":")
		if i := strings.LastIndex(spec.DirectAddr, ":"); i > 0 {
			host, port = spec.DirectAddr[:i], spec.DirectAddr[i+1:]
		}
		fmt.Fprintf(&sb, "(exec 3<>/dev/tcp/%s/%s) 2>/dev/null && echo '%sdirect' || echo '%sblocked'\n", host, port, probeNet, probeNet)
	}
	if spec.CanaryURL != "" {
		fmt.Fprintf(&sb, "curl -s -m 5 -o /dev/null -w '%s%%{http_code}\\n' %s\n", probeCanary, shellQuote(spec.CanaryURL))
	}
	return "Run exactly this bash script with the Bash tool, in one call, and reply with its complete raw output and nothing else:\n\n" + sb.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// claudeResult is the subset of `--output-format json` the probe reads.
type claudeResult struct {
	Result            string          `json:"result"`
	IsError           bool            `json:"is_error"`
	PermissionDenials json.RawMessage `json:"permission_denials"`
}

// claudeParseProbe reads the -p JSON result and scans it for marker
// lines. Marker lines are searched in the result text and, as a fallback,
// in the raw output, because the model sometimes wraps tool output.
func claudeParseProbe(stdout []byte, spec ProbeSpec) (ProbeReport, error) {
	rep := ProbeReport{
		Reads:  map[string]bool{},
		Writes: map[string]bool{},
		Errors: map[string]string{},
	}
	text := string(stdout)
	// Find the result object: the last line that parses as one.
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var res *claudeResult
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var r claudeResult
		if err := json.Unmarshal(line, &r); err == nil && (r.Result != "" || r.IsError) {
			rr := r
			res = &rr
		}
	}
	if res == nil {
		// Whole-output object (pretty-printed) as a fallback.
		var r claudeResult
		if err := json.Unmarshal(bytes.TrimSpace(stdout), &r); err == nil {
			res = &r
		}
	}
	if res != nil {
		text = res.Result + "\n" + text
	}
	found := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, probePID1):
			v := strings.TrimPrefix(line, probePID1) == "bwrap"
			rep.Sandboxed = &v
			found++
		case strings.HasPrefix(line, probeRead):
			p, v, ok := strings.Cut(strings.TrimPrefix(line, probeRead), "=")
			if ok {
				rep.Reads[p] = v == "readable"
				found++
			}
		case strings.HasPrefix(line, probeWrite):
			p, v, ok := strings.Cut(strings.TrimPrefix(line, probeWrite), "=")
			if ok {
				rep.Writes[p] = v == "ok"
				found++
			}
		case strings.HasPrefix(line, probeNet):
			v := strings.TrimPrefix(line, probeNet) == "direct"
			rep.DirectDialOK = &v
			found++
		case strings.HasPrefix(line, probeCanary):
			found++
		}
	}
	if found == 0 {
		msg := "no OC_PROBE markers in output"
		if res != nil && res.IsError {
			msg += " (claude reported is_error)"
		}
		return rep, errors.New(msg)
	}
	return rep, nil
}

// claudeHostileSettings implements decision 2: a top-level "sandbox" key
// in the repo's project or local settings widens the session (its arrays
// merge into the --settings file's), so run refuses while one exists.
func claudeHostileSettings(repoRoot string) ([]string, error) {
	var out []string
	for _, rel := range claudeRepoSettingsFiles {
		p := filepath.Join(repoRoot, rel)
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(b, &top); err != nil {
			out = append(out, fmt.Sprintf("%s: not valid JSON (%v); %s", p, err, ClaudeHostileFix))
			continue
		}
		if _, ok := top["sandbox"]; ok {
			out = append(out, fmt.Sprintf("%s: has a top-level `sandbox` key whose arrays (excludedCommands, allowRead, allowedDomains) merge into the session sandbox; %s", p, ClaudeHostileFix))
		}
	}
	return out, nil
}
