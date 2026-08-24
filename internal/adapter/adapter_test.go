package adapter

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/jaxsonoles/openclose/internal/adapter/fakecli"
)

func TestRegistryLookup(t *testing.T) {
	for _, name := range []string{"claude", "codex", "fakecli"} {
		c, err := Lookup(name)
		if err != nil {
			t.Fatalf("Lookup(%s): %v", name, err)
		}
		if c.Name != name {
			t.Errorf("Lookup(%s).Name = %q", name, c.Name)
		}
	}
	if _, err := Lookup("cursor"); err == nil || !strings.Contains(err.Error(), "claude, codex, fakecli") {
		t.Errorf("Lookup(cursor) err = %v, want list of known names", err)
	}
	if got := Names(); !reflect.DeepEqual(got, []string{"claude", "codex", "fakecli"}) {
		t.Errorf("Names() = %v", got)
	}
	if !Registry()["codex"].Experimental {
		t.Error("codex must be Experimental until Q2 is verified")
	}
	if Registry()["claude"].Experimental || Registry()["fakecli"].Experimental {
		t.Error("claude and fakecli must not be Experimental")
	}
}

func TestAllowedDomainsDedupSorted(t *testing.T) {
	cli := &CLI{Hosts: []string{"api.anthropic.com", "statsig.anthropic.com"}}
	got := AllowedDomains(cli,
		[]string{"api.stripe.com", "github.com", "API.Stripe.com", "*.stripe.com", ""},
		[]string{"pypi.org", "example.com", "api.anthropic.com"})
	want := append([]string{
		"*.stripe.com", "api.anthropic.com", "api.stripe.com", "example.com", "statsig.anthropic.com",
	}, Registries()...)
	want = dedupSorted(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("AllowedDomains =\n %v\nwant\n %v", got, want)
	}
	if !sort.StringsAreSorted(got) {
		t.Error("not sorted")
	}
	seen := map[string]int{}
	for _, h := range got {
		seen[h]++
		if seen[h] > 1 {
			t.Errorf("duplicate %s", h)
		}
	}
}

func TestRegistriesComplete(t *testing.T) {
	want := []string{"registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "proxy.golang.org",
		"sum.golang.org", "github.com", "objects.githubusercontent.com", "api.expo.dev"}
	if !reflect.DeepEqual(Registries(), want) {
		t.Errorf("Registries() = %v", Registries())
	}
}

func TestDefaultDenyRead(t *testing.T) {
	home := "/home/u"
	env := []string{"/repo/.env", "/repo/.env.local"}
	got := DefaultDenyRead(home, env, "/home/u/.local/share/openclose", "/home/u/.config/openclose/")
	want := []string{
		"/repo/.env", "/repo/.env.local",
		"/home/u/.local/share/openclose", "/home/u/.config/openclose",
		"/home/u/.aws", "/home/u/.netrc", "/home/u/.npmrc", "/home/u/.git-credentials",
		"/home/u/.config/gh", "/home/u/.docker/config.json", "/home/u/.ssh", "/home/u/.kube",
		"/home/u/.config/supabase",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DefaultDenyRead =\n %v\nwant\n %v", got, want)
	}
}

func TestDefaultDenyWrite(t *testing.T) {
	got := DefaultDenyWrite("/home/u", "/repo")
	want := []string{
		"/repo/.claude/settings.json", "/repo/.claude/settings.local.json",
		"/home/u/.claude/settings.json", "/home/u/.claude.json",
		"/repo/.codex/config.toml", "/home/u/.codex/config.toml",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DefaultDenyWrite =\n %v\nwant\n %v", got, want)
	}
}

func TestCAEnvClassification(t *testing.T) {
	wantReplace := []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "PIP_CERT", "GIT_SSL_CAINFO",
		"NPM_CONFIG_CAFILE", "AWS_CA_BUNDLE", "CARGO_HTTP_CAINFO", "DENO_CERT", "BUN_CA_CERTS",
		"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE", "NIX_SSL_CERT_FILE"}
	wantExtend := []string{"NODE_EXTRA_CA_CERTS"}
	for _, n := range wantReplace {
		if !ReplacesTrustStore(n) {
			t.Errorf("%s should replace the trust store", n)
		}
	}
	for _, n := range wantExtend {
		if ReplacesTrustStore(n) {
			t.Errorf("%s should extend the trust store", n)
		}
	}
	all := append(append([]string{}, wantReplace...), wantExtend...)
	sort.Strings(all)
	got := append([]string{}, DefaultCAEnv...)
	sort.Strings(got)
	if !reflect.DeepEqual(got, all) {
		t.Errorf("DefaultCAEnv = %v, want %v", got, all)
	}
	for _, n := range DefaultCAEnv {
		if n == "SSL_CERT_DIR" {
			t.Error("SSL_CERT_DIR must not be in the CA env set (it names a directory)")
		}
	}

	cfg := SessionConfig{CACertFile: "/s/ca.pem", CABundleFile: "/s/ca-bundle.pem", ProxyAddr: "127.0.0.1:4100"}
	env := CAEnviron(&CLI{CAEnv: DefaultCAEnv}, cfg)
	if len(env) != len(DefaultCAEnv) {
		t.Fatalf("CAEnviron produced %d entries, want %d", len(env), len(DefaultCAEnv))
	}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		want := cfg.CABundleFile
		if !ReplacesTrustStore(k) {
			want = cfg.CACertFile
		}
		if v != want {
			t.Errorf("%s=%s, want %s", k, v, want)
		}
	}
	codexEnv := CAEnviron(Registry()["codex"], cfg)
	if !contains(codexEnv, "CODEX_CA_CERTIFICATE="+cfg.CABundleFile) {
		t.Errorf("codex CA env missing CODEX_CA_CERTIFICATE: %v", codexEnv)
	}

	penv := ProxyEnviron(cfg)
	for _, want := range []string{"HTTPS_PROXY=http://127.0.0.1:4100", "HTTP_PROXY=http://127.0.0.1:4100",
		"https_proxy=http://127.0.0.1:4100", "http_proxy=http://127.0.0.1:4100", "NO_PROXY=", "no_proxy="} {
		if !contains(penv, want) {
			t.Errorf("ProxyEnviron missing %s: %v", want, penv)
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestFakeCLIRenderSettingsRoundTrip(t *testing.T) {
	cli := Registry()["fakecli"]
	cfg := SessionConfig{
		ProxyAddr:      "127.0.0.1:5555",
		DenyRead:       []string{"/r/.env", "/home/u/.ssh"},
		DenyWrite:      []string{"/r/.claude/settings.local.json"},
		AllowedDomains: []string{"api.fakecli.test", "github.com"},
	}
	b, err := cli.RenderSettings(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var s fakecli.Settings
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s.Proxy != cfg.ProxyAddr || !s.Sandbox ||
		!reflect.DeepEqual(s.DenyRead, cfg.DenyRead) ||
		!reflect.DeepEqual(s.DenyWrite, cfg.DenyWrite) ||
		!reflect.DeepEqual(s.AllowedDomains, cfg.AllowedDomains) {
		t.Errorf("round trip mismatch: %+v", s)
	}
	if got := cli.SessionArgs("/tmp/s.json"); !reflect.DeepEqual(got, []string{"--settings", "/tmp/s.json"}) {
		t.Errorf("SessionArgs = %v", got)
	}
	if got := cli.ProbeArgs("/tmp/s.json", "/tmp/p.json"); !reflect.DeepEqual(got, []string{"--settings", "/tmp/s.json", "--script", "/tmp/p.json"}) {
		t.Errorf("ProbeArgs = %v", got)
	}
	if !cli.ProbeScriptIsFile {
		t.Error("fakecli probe script must be a file")
	}
}

func TestFakeCLIProbeScriptAndParse(t *testing.T) {
	cli := Registry()["fakecli"]
	spec := ProbeSpec{
		CanaryURL:  "http://canary.openclose.invalid/abc",
		DirectAddr: "192.0.2.1:9",
		ReadPaths:  []string{"/r/.env"},
		WritePaths: []string{"/r/.claude/settings.local.json"},
	}
	var sc fakecli.Script
	if err := json.Unmarshal([]byte(cli.ProbeScript(SessionConfig{}, spec)), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Direct != "" {
		t.Error("fakecli must not attempt a direct dial: it shares the host network")
	}
	if len(sc.Requests) != 1 || sc.Requests[0].URL != spec.CanaryURL {
		t.Errorf("script requests = %+v", sc.Requests)
	}
	if !reflect.DeepEqual(sc.Reads, spec.ReadPaths) || !reflect.DeepEqual(sc.Writes, spec.WritePaths) {
		t.Errorf("script paths = %+v", sc)
	}

	out := strings.Join([]string{
		`{"sandboxed":true}`,
		`{"env":{"HTTPS_PROXY":"http://127.0.0.1:1"}}`,
		`noise line`,
		`{"read":"/r/.env","ok":false,"err":"permission denied"}`,
		`{"read":"/other","ok":true}`,
		`{"write":"/r/.claude/settings.local.json","ok":false,"err":"read-only file system"}`,
		`{"request":"http://canary.openclose.invalid/abc","status":200,"body":"openclose-canary abc"}`,
	}, "\n")
	rep, err := cli.ParseProbe([]byte(out), spec)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Sandboxed == nil || !*rep.Sandboxed {
		t.Error("Sandboxed not parsed")
	}
	if rep.DirectDialOK != nil {
		t.Error("DirectDialOK should be nil when not attempted")
	}
	if rep.Reads["/r/.env"] || !rep.Reads["/other"] || rep.Writes["/r/.claude/settings.local.json"] {
		t.Errorf("reads/writes = %v / %v", rep.Reads, rep.Writes)
	}
	if rep.Errors["/r/.env"] != "permission denied" {
		t.Errorf("Errors = %v", rep.Errors)
	}
	if _, err := cli.ParseProbe([]byte("nothing\n"), spec); err == nil {
		t.Error("expected error on output with no JSON lines")
	}
}

func TestCodexIsUnverified(t *testing.T) {
	cli := Registry()["codex"]
	if _, err := cli.RenderSettings(SessionConfig{}); err == nil || !strings.Contains(err.Error(), "Q2") {
		t.Errorf("codex RenderSettings err = %v", err)
	}
	if cli.SupportsVersion("1.0.0") {
		t.Error("codex must not claim version support before Q2")
	}
	files := cli.SettingsFilesFor("/repo")
	if !contains(files, "/repo/.codex/config.toml") {
		t.Errorf("codex settings files = %v", files)
	}
}

func TestVersionParsing(t *testing.T) {
	if !VersionAtLeast("2.1.241 (Claude Code)", 2, 1, 0) || VersionAtLeast("2.0.99", 2, 1, 0) || VersionAtLeast("junk", 0, 0, 0) {
		t.Error("VersionAtLeast wrong")
	}
	if a, b, c, ok := ParseVersion("v0.11.1"); !ok || a != 0 || b != 11 || c != 1 {
		t.Errorf("ParseVersion = %d %d %d %v", a, b, c, ok)
	}
}

func TestSettingsFilesFor(t *testing.T) {
	cli := Registry()["claude"]
	files := cli.SettingsFilesFor("/repo")
	for _, want := range []string{
		filepath.Join("/repo", ".claude", "settings.json"),
		filepath.Join("/repo", ".claude", "settings.local.json"),
	} {
		if !contains(files, want) {
			t.Errorf("missing %s in %v", want, files)
		}
	}
	if len(files) != 4 {
		t.Errorf("claude hashes %d files, want 4: %v", len(files), files)
	}
}
