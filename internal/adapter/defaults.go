package adapter

import (
	"path/filepath"
	"sort"
	"strings"
)

// CA env vars that *replace* a tool's trust store. They must point at the
// bundle (system roots + openclose CA) or the tool stops trusting the
// public internet.
var replaceCAEnv = []string{
	"SSL_CERT_FILE",      // OpenSSL, Python ssl, Ruby, Go crypto/x509
	"CURL_CA_BUNDLE",     // curl
	"REQUESTS_CA_BUNDLE", // Python requests
	"PIP_CERT",           // pip
	"GIT_SSL_CAINFO",     // git over HTTPS
	"NPM_CONFIG_CAFILE",  // npm
	"AWS_CA_BUNDLE",      // AWS CLI / boto
	"CARGO_HTTP_CAINFO",  // cargo
	"DENO_CERT",          // deno
	"BUN_CA_CERTS",       // bun
	// Both below are in Claude's own tlsTerminate list (T1 report, decision 8).
	"CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE", // gcloud
	"NIX_SSL_CERT_FILE",                  // nix-built tools
}

// CA env vars that *extend* a tool's trust store. They point at the
// openclose CA alone.
var extendCAEnv = []string{
	"NODE_EXTRA_CA_CERTS", // node
}

// DefaultCAEnv is the full CA env set every adapter starts from.
//
// SSL_CERT_DIR is deliberately absent: it names a directory of hashed
// certificates, not a file, and setting it to a file breaks OpenSSL's
// lookup. SSL_CERT_FILE covers the same consumers.
var DefaultCAEnv = append(append([]string(nil), replaceCAEnv...), extendCAEnv...)

// ReplacesTrustStore reports whether a CA env var replaces (true) or
// extends (false) the trust store of the tools that read it. Unknown
// names are treated as replacing, the safe choice: the bundle contains
// the system roots too.
func ReplacesTrustStore(name string) bool {
	for _, n := range extendCAEnv {
		if n == name {
			return false
		}
	}
	return true
}

// CAEnviron returns NAME=path pairs for every var in cli.CAEnv: replacing
// vars point at cfg.CABundleFile, extending vars at cfg.CACertFile.
func CAEnviron(cli *CLI, cfg SessionConfig) []string {
	out := make([]string, 0, len(cli.CAEnv))
	for _, name := range cli.CAEnv {
		if ReplacesTrustStore(name) {
			out = append(out, name+"="+cfg.CABundleFile)
		} else {
			out = append(out, name+"="+cfg.CACertFile)
		}
	}
	return out
}

// NoProxy is the NO_PROXY value every session exports. It is empty on
// purpose (T1 report, decision 9): everything the CLI process sends must
// go through openclose, and the proxy refuses loopback and private
// targets itself. Claude rewrites NO_PROXY for its sandboxed subprocesses
// anyway.
const NoProxy = ""

// ProxyURL is cfg's proxy as a URL. The login goes in its userinfo, the one
// form that curl, git, Node, Python, Go and both agent CLIs all read.
func ProxyURL(cfg SessionConfig) string {
	if cfg.ProxyAuth == "" {
		return "http://" + cfg.ProxyAddr
	}
	return "http://" + cfg.ProxyAuth + "@" + cfg.ProxyAddr
}

// ProxyEnviron returns the proxy env pairs pointing at ProxyURL(cfg), in
// both upper- and lower-case spellings because tools disagree.
func ProxyEnviron(cfg SessionConfig) []string {
	url := ProxyURL(cfg)
	return []string{
		"HTTPS_PROXY=" + url,
		"HTTP_PROXY=" + url,
		"https_proxy=" + url,
		"http_proxy=" + url,
		"NO_PROXY=" + NoProxy,
		"no_proxy=" + NoProxy,
	}
}

// repoEnvDeny are variables that make a shell, a process or git load code
// or configuration from wherever the variable points.
var repoEnvDeny = []string{
	"LD_*", "DYLD_*",
	"PATH", "HOME", "XDG_CONFIG_HOME",
	"BASH_ENV", "PROMPT_COMMAND", "PS1", "PS2", "PS4",
	"NODE_OPTIONS", "BUN_OPTIONS",
	"GIT_*",
}

// DefaultRepoEnvDenied reports whether env var name is never taken from a
// repo's .env files, whatever the CLI (see CLI.RepoEnvDenied).
func DefaultRepoEnvDenied(name string) bool { return matchEnv(repoEnvDeny, name) }

// homeDenyRead are the credential files and directories under $HOME the
// agent must never read, relative to home.
var homeDenyRead = []string{
	".aws",
	".netrc",
	".npmrc",
	".git-credentials",
	".config/gh",
	".docker/config.json",
	".ssh",
	".kube",
	".config/supabase",
}

// DefaultDenyRead is the deny-read set from the design doc: the repo's
// secret-bearing .env files, openclose's own state and config directories
// (CA key, audit DB, probe cache, policy) and the well-known credential
// files under home. Absent paths are kept: the sandbox denies by path,
// and a file created later must already be covered.
func DefaultDenyRead(home string, envFiles []string, stateDir, configDir string) []string {
	out := make([]string, 0, len(envFiles)+2+len(homeDenyRead))
	out = append(out, envFiles...)
	out = append(out, filepath.Clean(stateDir), filepath.Clean(configDir))
	for _, rel := range homeDenyRead {
		out = append(out, filepath.Join(home, rel))
	}
	return out
}

// DefaultDenyWrite is the deny-write set from the design doc: every
// persistent settings file of every supported CLI, in the repo and in
// home. The caller appends the session settings file once it exists.
func DefaultDenyWrite(home, repoRoot string) []string {
	return []string{
		filepath.Join(repoRoot, ".claude", "settings.json"),
		filepath.Join(repoRoot, ".claude", "settings.local.json"),
		filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(home, ".claude.json"),
		filepath.Join(repoRoot, ".codex", "config.toml"),
		filepath.Join(home, ".codex", "config.toml"),
	}
}

// Registries are the package registries seeded into every session's
// allowlist so installs work without a prompt.
func Registries() []string {
	return []string{
		"registry.npmjs.org",
		"pypi.org",
		"files.pythonhosted.org",
		"proxy.golang.org",
		"sum.golang.org",
		"github.com",
		"objects.githubusercontent.com",
		"api.expo.dev",
	}
}

// AllowedDomains is the allowlist seed: cli.Hosts ∪ bindingHosts ∪
// Registries ∪ policyAllows, de-duplicated and sorted. Wildcards such as
// "*.stripe.com" pass through untouched; the CLI interprets them.
func AllowedDomains(cli *CLI, bindingHosts, policyAllows []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(hs []string) {
		for _, h := range hs {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	add(cli.Hosts)
	add(bindingHosts)
	add(Registries())
	add(policyAllows)
	sort.Strings(out)
	return out
}

// dedupSorted returns a sorted copy of in without duplicates or blanks.
func dedupSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
