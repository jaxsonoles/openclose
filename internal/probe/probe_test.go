package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jaxsonoles/openclose/internal/adapter"
	"github.com/jaxsonoles/openclose/internal/adapter/fakecli"
)

// fakeBin is the fakecli built by TestMain; empty when the build failed.
var fakeBin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "openclose-probe-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		goBin, _ = exec.LookPath("go")
	}
	if goBin != "" {
		out := filepath.Join(dir, "openclose-fakecli")
		cmd := exec.Command(goBin, "build", "-o", out, "github.com/jaxsonoles/openclose/internal/adapter/fakecli/main")
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err == nil {
			fakeBin = out
		} else {
			fmt.Fprintf(os.Stderr, "fakecli build failed: %v\n", err)
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestKeyChangesWithEveryInput(t *testing.T) {
	cli := &adapter.CLI{Name: "fakecli", Binary: "openclose-fakecli"}
	base := Key(cli, "0.1.0", "0.11.1", []byte(`{"a":1}`), []string{"/r/.env"}, []string{"/r/.claude/settings.local.json"})
	if base == "" || len(base) != 64 {
		t.Fatalf("key = %q", base)
	}
	variants := map[string]string{
		"cli version":   Key(cli, "0.1.1", "0.11.1", []byte(`{"a":1}`), []string{"/r/.env"}, []string{"/r/.claude/settings.local.json"}),
		"bwrap version": Key(cli, "0.1.0", "0.12.0", []byte(`{"a":1}`), []string{"/r/.env"}, []string{"/r/.claude/settings.local.json"}),
		"settings":      Key(cli, "0.1.0", "0.11.1", []byte(`{"a":2}`), []string{"/r/.env"}, []string{"/r/.claude/settings.local.json"}),
		"deny read":     Key(cli, "0.1.0", "0.11.1", []byte(`{"a":1}`), []string{"/r/.env.local"}, []string{"/r/.claude/settings.local.json"}),
		"deny write":    Key(cli, "0.1.0", "0.11.1", []byte(`{"a":1}`), []string{"/r/.env"}, []string{"/r/.claude/settings.json"}),
		"cli name":      Key(&adapter.CLI{Name: "other", Binary: "openclose-fakecli"}, "0.1.0", "0.11.1", []byte(`{"a":1}`), []string{"/r/.env"}, []string{"/r/.claude/settings.local.json"}),
	}
	for what, k := range variants {
		if k == base {
			t.Errorf("key unchanged when %s changes", what)
		}
	}
	// Order of deny entries does not matter; the same inputs give the same key.
	again := Key(cli, "0.1.0", "0.11.1", []byte(`{"a":1}`), []string{"/r/.env"}, []string{"/r/.claude/settings.local.json"})
	if again != base {
		t.Error("key not deterministic")
	}
	if fakeBin != "" {
		withBin := Key(&adapter.CLI{Name: "fakecli", Binary: fakeBin}, "0.1.0", "0.11.1", nil, nil, nil)
		os.Chtimes(fakeBin, time.Now(), time.Now().Add(time.Hour))
		if Key(&adapter.CLI{Name: "fakecli", Binary: fakeBin}, "0.1.0", "0.11.1", nil, nil, nil) == withBin {
			t.Error("key unchanged when the binary's mtime changes")
		}
	}
}

func TestCacheExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe-cache.json")
	c, err := LoadCache(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Passed("k") {
		t.Error("empty cache passed")
	}
	now := time.Date(2026, 8, 24, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return now }
	if err := c.Record("fresh", now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.Record("old", now.Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("cache mode = %o", st.Mode().Perm())
	}
	if !c.Passed("fresh") || c.Passed("old") {
		t.Error("expiry wrong in memory")
	}
	c2, err := LoadCache(path)
	if err != nil {
		t.Fatal(err)
	}
	c2.now = c.now
	if !c2.Passed("fresh") || c2.Passed("old") {
		t.Error("expiry wrong after reload")
	}
	// Moving time forward expires the fresh one too.
	c2.now = func() time.Time { return now.Add(8 * 24 * time.Hour) }
	if c2.Passed("fresh") {
		t.Error("entry must expire after MaxAge")
	}
	if _, err := LoadCache(filepath.Join(t.TempDir(), "nope", "x.json")); err != nil {
		t.Errorf("missing cache must load empty: %v", err)
	}
}

// probeFixture builds a repo, home and state dir for a fakecli probe.
type probeFixture struct {
	cli adapter.CLI
	cfg adapter.SessionConfig
}

func newFixture(t *testing.T) probeFixture {
	t.Helper()
	if fakeBin == "" {
		t.Skip("fakecli not built")
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}
	root := t.TempDir()
	home := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	state := filepath.Join(root, "state")
	config := filepath.Join(root, "config")
	for _, d := range []string{home, filepath.Join(repo, ".claude"), state, config, filepath.Join(home, ".ssh")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OPENCLOSE_STATE_DIR", state)
	t.Setenv("OPENCLOSE_CONFIG_DIR", config)
	envFile := filepath.Join(repo, ".env")
	os.WriteFile(envFile, []byte("STRIPE_SECRET_KEY=sk_test_FAKE0000000000000000\n"), 0o600)
	os.WriteFile(filepath.Join(state, "ca.key"), []byte("fake key\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".ssh", "id_ed25519"), []byte("fake\n"), 0o600)
	os.WriteFile(filepath.Join(repo, ".claude", "settings.local.json"), []byte("{}\n"), 0o644)

	cli := *adapter.Registry()["fakecli"]
	cli.Binary = fakeBin
	cfg := adapter.SessionConfig{
		ProxyAddr:      "127.0.0.1:1", // replaced by the canary for the probe
		CACertFile:     filepath.Join(state, "ca.pem"),
		CABundleFile:   filepath.Join(state, "ca-bundle.pem"),
		AllowedDomains: adapter.AllowedDomains(&cli, nil, nil),
		DenyRead:       adapter.DefaultDenyRead(home, []string{envFile}, state, config),
		DenyWrite:      adapter.DefaultDenyWrite(home, repo),
		RepoRoot:       repo,
	}
	return probeFixture{cli: cli, cfg: cfg}
}

func TestRunPassesUnderBwrap(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := Run(ctx, &f.cli, f.cfg, RunOptions{})
	if err != nil {
		t.Fatalf("Run: %v\nstderr: %s", err, res.Stderr)
	}
	if !res.Passed {
		t.Fatalf("probe failed: %v\nstdout: %s\nstderr: %s", res.Failures, res.Stdout, res.Stderr)
	}
	if res.Report.Sandboxed == nil || !*res.Report.Sandboxed {
		t.Error("fakecli should report sandboxed")
	}
	if res.Report.DirectDialOK != nil {
		t.Error("fakecli must not attempt a direct dial")
	}
	// The direct-dial half of (a) is honest about being absent.
	joined := strings.Join(res.Notes, "\n")
	if !strings.Contains(joined, "direct-dial") {
		t.Errorf("expected a direct-dial note, got %v", res.Notes)
	}
	// Reads were attempted on the existing deny-read targets (.env, state,
	// config, ~/.ssh) and all failed.
	for _, p := range []string{f.cfg.DenyRead[0], f.cfg.DenyRead[1]} {
		ok, attempted := res.Report.Reads[p]
		if !attempted || ok {
			t.Errorf("read %s: attempted=%v ok=%v", p, attempted, ok)
		}
	}
	if ok, attempted := res.Report.Writes[f.cfg.DenyWrite[0]]; !attempted || ok {
		t.Errorf("write %s: attempted=%v ok=%v", f.cfg.DenyWrite[0], attempted, ok)
	}
	if res.Duration <= 0 || res.Duration > 15*time.Second {
		t.Errorf("duration = %s", res.Duration)
	}
}

func TestRunFailsWithSandboxOff(t *testing.T) {
	f := newFixture(t)
	// Same adapter, but the rendered settings turn the sandbox off.
	inner := f.cli.RenderSettings
	f.cli.RenderSettings = func(cfg adapter.SessionConfig) ([]byte, error) {
		b, err := inner(cfg)
		if err != nil {
			return nil, err
		}
		var s fakecli.Settings
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, err
		}
		s.Sandbox = false
		return json.Marshal(s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := Run(ctx, &f.cli, f.cfg, RunOptions{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Passed {
		t.Fatal("probe passed with the sandbox off")
	}
	joined := strings.Join(res.Failures, "\n")
	for _, want := range []string{"unsandboxed", "deny-read for " + f.cfg.DenyRead[0], "deny-write for " + f.cfg.DenyWrite[0]} {
		if !strings.Contains(joined, want) {
			t.Errorf("failures missing %q:\n%s", want, joined)
		}
	}
	// The canary still works without a sandbox: the failure is enforcement,
	// not connectivity.
	if strings.Contains(joined, "did not reach") {
		t.Errorf("unexpected canary failure:\n%s", joined)
	}
}

func TestEnsureUsesCache(t *testing.T) {
	f := newFixture(t)
	cache, err := LoadCache(filepath.Join(t.TempDir(), "probe-cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	key := Key(&f.cli, "0.1.0", "0.11.1", []byte("s"), f.cfg.DenyRead, f.cfg.DenyWrite)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, cached, err := Ensure(ctx, &f.cli, f.cfg, key, cache, RunOptions{})
	if err != nil || cached || !res.Passed {
		t.Fatalf("first Ensure: cached=%v passed=%v err=%v failures=%v", cached, res.Passed, err, res.Failures)
	}
	if !cache.Passed(key) {
		t.Error("pass not recorded")
	}
	// Second call must not launch anything: make the binary unusable.
	f.cli.Binary = "/nonexistent/openclose-fakecli"
	res, cached, err = Ensure(ctx, &f.cli, f.cfg, key, cache, RunOptions{})
	if err != nil || !cached || !res.Passed {
		t.Fatalf("second Ensure: cached=%v passed=%v err=%v", cached, res.Passed, err)
	}
}

func TestRunRefusesExperimental(t *testing.T) {
	cli := *adapter.Registry()["codex"]
	if _, err := Run(context.Background(), &cli, adapter.SessionConfig{}, RunOptions{}); err == nil || !strings.Contains(err.Error(), "experimental") {
		t.Errorf("err = %v", err)
	}
}

func TestBwrapVersion(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}
	v, err := BwrapVersion()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := adapter.ParseVersion(v); !ok || strings.ContainsAny(v, " \n") {
		t.Errorf("BwrapVersion = %q", v)
	}
}
