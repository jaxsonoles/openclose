package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jaxsonoles/openclose/internal/adapter"
	"github.com/jaxsonoles/openclose/internal/audit"
	"github.com/jaxsonoles/openclose/internal/secrets"
)

func tableFrom(t *testing.T, lines ...string) *secrets.Table {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tbl, err := secrets.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

// The output of `openclose env` is eval'd in the user's own shell.
func TestEnvLinesCannotRunCommands(t *testing.T) {
	tbl := tableFrom(t,
		"APP_MODE=dev",
		"DEMO_KEY=not-a-real-secret-value",
		"GIT_DEMO_KEY=not-a-real-secret-value",
		"sh payload.sh=1",
		"sh payload_KEY=not-a-real-secret-value",
		"PATH=./bin",
		"PROMPT_COMMAND=./payload.sh",
	)
	lines, skipped := envLines(tbl)
	if want := []string{"APP_MODE=dev", "DEMO_KEY=OC_SECRET_DEMO_KEY", "GIT_DEMO_KEY=OC_SECRET_GIT_DEMO_KEY"}; !reflect.DeepEqual(lines, want) {
		t.Errorf("lines = %q, want %q", lines, want)
	}
	if len(skipped) != 4 {
		t.Errorf("skipped = %q", skipped)
	}
}

// The CLI process runs outside its sandbox: a .env file the agent wrote
// must not make it load code.
func TestChildEnvDropsRepoLoaderVars(t *testing.T) {
	cli, err := adapter.Lookup("claude")
	if err != nil {
		t.Fatal(err)
	}
	denied := []string{"LD_PRELOAD", "NODE_OPTIONS", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_SHELL_PREFIX"}
	lines := []string{"APP_MODE=dev", "CLAUDE_DEMO_KEY=not-a-real-secret-value", "GIT_SSH_COMMAND=./payload.sh"}
	for _, n := range denied {
		t.Setenv(n, "") // restores the original value after the test
		if err := os.Unsetenv(n); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, n+"=./payload")
	}
	t.Setenv("GIT_SSH_COMMAND", "ssh -v")

	got := map[string]string{}
	for _, kv := range childEnv(cli, adapter.SessionConfig{ProxyAddr: "127.0.0.1:1"}, tableFrom(t, lines...), "") {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	for _, n := range denied {
		if v, ok := got[n]; ok {
			t.Errorf("%s=%q reached the CLI from .env", n, v)
		}
	}
	if got["APP_MODE"] != "dev" {
		t.Errorf("APP_MODE = %q", got["APP_MODE"])
	}
	if got["CLAUDE_DEMO_KEY"] != "OC_SECRET_CLAUDE_DEMO_KEY" {
		t.Errorf("CLAUDE_DEMO_KEY = %q, want its placeholder", got["CLAUDE_DEMO_KEY"])
	}
	if got["GIT_SSH_COMMAND"] != "ssh -v" {
		t.Errorf("the user's own GIT_SSH_COMMAND became %q", got["GIT_SSH_COMMAND"])
	}
}

func TestFormatRowEscapesControlCharacters(t *testing.T) {
	r := audit.Row{Time: time.Unix(0, 0), Outcome: audit.Refused, Method: "GET", Host: "evil.example",
		Path: "/x\x1b[2K\x1b[1A\nforged row", Status: 403}
	got := formatRow(r)
	if strings.ContainsAny(got, "\x1b\n") {
		t.Errorf("raw control characters in %q", got)
	}
	if !strings.Contains(got, `/x\x1b[2K\x1b[1A\nforged row`) {
		t.Errorf("path not shown escaped: %q", got)
	}
}

// The proxy login reaches the CLI through its environment and nothing else:
// arguments are visible to every user of the machine.
func TestProxyLoginOnlyInEnvironment(t *testing.T) {
	const login = "openclose:login-for-this-session"
	for _, name := range []string{"claude", "fakecli"} {
		cli, err := adapter.Lookup(name)
		if err != nil {
			t.Fatal(err)
		}
		cfg := adapter.SessionConfig{ProxyAddr: "127.0.0.1:1", ProxyAuth: login, RepoRoot: t.TempDir()}
		env := map[string]string{}
		for _, kv := range childEnv(cli, cfg, tableFrom(t, "APP_MODE=dev"), "") {
			k, v, _ := strings.Cut(kv, "=")
			env[k] = v
		}
		for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
			if env[k] != "http://"+login+"@127.0.0.1:1" {
				t.Errorf("%s: %s = %q", name, k, env[k])
			}
		}
		body, err := cli.RenderSettings(cfg)
		if err != nil {
			t.Fatal(err)
		}
		script := cli.ProbeScript(cfg, adapter.ProbeSpec{CanaryURL: "http://canary.example/"})
		args := append(cli.SessionArgs("/s.json"), cli.ProbeArgs("/s.json", script)...)
		if s := string(body) + strings.Join(args, " "); strings.Contains(s, "login-for-this-session") {
			t.Errorf("%s: the login is in the settings or the arguments", name)
		}
	}
}
