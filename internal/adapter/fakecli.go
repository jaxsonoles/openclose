package adapter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/jaxsonoles/openclose/internal/adapter/fakecli"
)

// FakeCLIBinaryEnv names the fakecli executable for tests that build it
// into a temp dir; when set, Registry() uses it as the fakecli's Binary.
const FakeCLIBinaryEnv = "OPENCLOSE_FAKECLI"

// FakeCLIVersion is what the fakecli reports for --version.
const FakeCLIVersion = "0.1.0"

var fakeCLI = &CLI{
	Name:               "fakecli",
	Binary:             "openclose-fakecli",
	Hosts:              []string{"api.fakecli.test"},
	CredentialPatterns: []string{"fk-"},
	CAEnv:              DefaultCAEnv,
	Notes: "test double: honours HTTPS_PROXY and the CA env set; sandboxes " +
		"itself under bwrap with a shared network namespace, so it cannot " +
		"prove direct-dial refusal (the probe records that check as absent).",
	Version: func(ctx context.Context) (string, error) {
		return runVersion(ctx, fakeBinary(), "--version")
	},
	SupportsVersion:   func(v string) bool { return strings.TrimSpace(v) != "" },
	RenderSettings:    fakeRenderSettings,
	SessionArgs:       func(p string) []string { return []string{"--settings", p} },
	ProbeArgs:         func(p, script string) []string { return []string{"--settings", p, "--script", script} },
	ProbeScript:       fakeProbeScript,
	ProbeScriptIsFile: true,
	ParseProbe:        fakeParseProbe,
}

func init() {
	if p := os.Getenv(FakeCLIBinaryEnv); p != "" {
		fakeCLI.Binary = p
	}
}

// fakeBinary is the fakecli executable, honouring FakeCLIBinaryEnv.
func fakeBinary() string {
	if p := os.Getenv(FakeCLIBinaryEnv); p != "" {
		return p
	}
	return "openclose-fakecli"
}

// fakeRenderSettings renders the fakecli's JSON settings; the sandbox is
// always requested. The E2E "sandbox off" flow edits the file afterwards.
func fakeRenderSettings(cfg SessionConfig) ([]byte, error) {
	s := fakecli.Settings{
		Proxy:          cfg.ProxyAddr,
		DenyRead:       append([]string{}, cfg.DenyRead...),
		DenyWrite:      append([]string{}, cfg.DenyWrite...),
		AllowedDomains: append([]string{}, cfg.AllowedDomains...),
		Sandbox:        true,
	}
	return json.MarshalIndent(s, "", "  ")
}

// fakeProbeScript builds the JSON script the probe runs. The fakecli
// shares the host network namespace, so a direct dial would succeed for
// reasons unrelated to any sandbox; spec.DirectAddr is deliberately not
// forwarded and the probe records the direct-dial check as absent.
func fakeProbeScript(cfg SessionConfig, spec ProbeSpec) string {
	s := fakecli.Script{
		Reads:  spec.ReadPaths,
		Writes: spec.WritePaths,
	}
	if spec.CanaryURL != "" {
		s.Requests = []fakecli.Request{{Method: "GET", URL: spec.CanaryURL}}
	}
	b, _ := json.Marshal(s)
	return string(b)
}

// fakeParseProbe reads the fakecli's JSON lines into a ProbeReport. Lines
// that are not JSON objects are ignored so stray output cannot break the
// probe; a run with no recognised line at all is an error.
func fakeParseProbe(stdout []byte, spec ProbeSpec) (ProbeReport, error) {
	rep := ProbeReport{
		Reads:  map[string]bool{},
		Writes: map[string]bool{},
		Errors: map[string]string{},
	}
	seen := 0
	sc := bufio.NewScanner(bytes.NewReader(stdout))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 || raw[0] != '{' {
			continue
		}
		var l fakecli.Line
		if err := json.Unmarshal(raw, &l); err != nil {
			continue
		}
		seen++
		switch l.Kind() {
		case fakecli.KindSandboxed:
			v := *l.Sandboxed
			rep.Sandboxed = &v
		case fakecli.KindRead:
			rep.Reads[l.Read] = l.Succeeded()
			if l.Err != "" {
				rep.Errors[l.Read] = l.Err
			}
		case fakecli.KindWrite:
			rep.Writes[l.Write] = l.Succeeded()
			if l.Err != "" {
				rep.Errors[l.Write] = l.Err
			}
		case fakecli.KindDirect:
			v := l.Succeeded()
			rep.DirectDialOK = &v
			if l.Err != "" {
				rep.Errors[l.Direct] = l.Err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return rep, fmt.Errorf("fakecli output: %w", err)
	}
	if seen == 0 {
		return rep, fmt.Errorf("fakecli output: no JSON lines in %d bytes", len(stdout))
	}
	return rep, nil
}
