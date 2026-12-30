package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jaxsonoles/openclose/internal/adapter"
	"github.com/jaxsonoles/openclose/internal/paths"
	"github.com/jaxsonoles/openclose/internal/policy"
	"github.com/jaxsonoles/openclose/internal/secrets"
	"github.com/jaxsonoles/openclose/internal/shim"
)

// buildSession assembles the CLI-agnostic session configuration: deny
// sets, allowlist seed, CA files, proxy address.
func buildSession(cli *adapter.CLI, root, proxyAddr string, tbl *secrets.Table, pol policy.Policy) adapter.SessionConfig {
	home := paths.Home()
	denyRead := adapter.DefaultDenyRead(home, tbl.Files(), paths.StateDir(), paths.ConfigDir())
	denyRead = append(denyRead, cli.ExtraDenyRead...)
	denyRead = removeAllowed(denyRead, pol.AllowReads)
	denyWrite := adapter.DefaultDenyWrite(home, root)
	denyWrite = append(denyWrite, cli.ExtraDenyWrite...)
	return adapter.SessionConfig{
		ProxyAddr:      proxyAddr,
		CACertFile:     paths.CACertFile(),
		CABundleFile:   paths.CABundleFile(),
		AllowedDomains: adapter.AllowedDomains(cli, tbl.BindingHosts(), pol.Allows),
		DenyRead:       denyRead,
		DenyWrite:      denyWrite,
		RepoRoot:       root,
	}
}

// removeAllowed drops deny-read entries the user widened with allow-read.
func removeAllowed(deny, allowed []string) []string {
	if len(allowed) == 0 {
		return deny
	}
	out := deny[:0:0]
	for _, d := range deny {
		keep := true
		for _, a := range allowed {
			if d == a {
				keep = false
				break
			}
		}
		if keep {
			out = append(out, d)
		}
	}
	return out
}

// ensureRequiredBinaries checks the CLI's RequiredBinaries. A missing
// socat is answered with openclose's own shim (a symlink to this binary
// in paths.ShimDir()); anything else missing is an error. It returns the
// directory to prepend to PATH, or "" when nothing was shimmed.
func ensureRequiredBinaries(cli *adapter.CLI) (string, error) {
	var missing []string
	extraPath := ""
	for _, b := range cli.RequiredBinaries {
		if _, err := exec.LookPath(b); err == nil {
			continue
		}
		if b == shim.Name {
			dir, err := installShim()
			if err != nil {
				return "", fmt.Errorf("socat is not installed and the openclose shim could not be set up: %w", err)
			}
			extraPath = dir
			continue
		}
		missing = append(missing, b)
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("%s needs %s on PATH; install it and retry", cli.Name, strings.Join(missing, ", "))
	}
	return extraPath, nil
}

// installShim makes paths.ShimDir()/socat a symlink to this executable.
func installShim() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	self, err = filepath.EvalSymlinks(self)
	if err != nil {
		return "", err
	}
	dir := paths.ShimDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	link := filepath.Join(dir, shim.Name)
	if cur, err := os.Readlink(link); err == nil && cur == self {
		return dir, nil
	}
	_ = os.Remove(link)
	if err := os.Symlink(self, link); err != nil {
		return "", err
	}
	return dir, nil
}

// prependPath returns env with dir prepended to PATH.
func prependPath(env []string, dir string) []string {
	if dir == "" {
		return env
	}
	out := make([]string, 0, len(env)+1)
	found := false
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == "PATH" {
			out = append(out, "PATH="+dir+string(os.PathListSeparator)+v)
			found = true
			continue
		}
		out = append(out, kv)
	}
	if !found {
		out = append(out, "PATH="+dir)
	}
	return out
}

// baseEnv is the parent environment minus the adapter's UnsetEnv and any
// proxy / CA / openclose variables, so nothing stale leaks into a session.
func baseEnv(cli *adapter.CLI, cfg adapter.SessionConfig) []string {
	drop := map[string]bool{secrets.SandboxEnv: true, "OC_PROBE": true}
	for _, kv := range append(adapter.ProxyEnviron(cfg), adapter.CAEnviron(cli, cfg)...) {
		k, _, _ := strings.Cut(kv, "=")
		drop[k] = true
	}
	var out []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if drop[k] || cli.ShouldUnset(k) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// childEnv is the full environment the CLI is launched with: base +
// proxy + CA vars, then every secret replaced by its placeholder and
// OC_SANDBOX=1 (tbl.Environ), with the shim dir on PATH if needed.
// Clear variables only the .env files define are dropped when the adapter
// does not accept them from the repo (adapter.CLI.RepoEnvDenied). A secret
// is kept: its value here is only the placeholder.
func childEnv(cli *adapter.CLI, cfg adapter.SessionConfig, tbl *secrets.Table, shimDir string) []string {
	env := baseEnv(cli, cfg)
	env = append(env, adapter.ProxyEnviron(cfg)...)
	env = append(env, adapter.CAEnviron(cli, cfg)...)
	env = prependPath(env, shimDir)
	own := map[string]bool{}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		own[k] = true
	}
	var out []string
	for _, kv := range tbl.Environ(env) {
		k, _, _ := strings.Cut(kv, "=")
		if _, secret := tbl.ByName(k); !secret && !own[k] && cli.RepoEnvDenied(k) {
			fmt.Fprintf(os.Stderr, "openclose: warning: %s from .env is not passed to %s\n", k, cli.Name)
			continue
		}
		out = append(out, kv)
	}
	return out
}

// preflight runs the checks that must pass before anything is revealed:
// adapter usable, hostile repo settings absent, CLI version supported.
func preflight(ctx context.Context, cli *adapter.CLI, root string) (version string, err error) {
	if cli.Experimental {
		return "", fmt.Errorf("the %s adapter's sandbox contract has not been verified on this machine (%s)", cli.Name, cli.Notes)
	}
	if cli.HostileSettings != nil {
		bad, err := cli.HostileSettings(root)
		if err != nil {
			return "", err
		}
		if len(bad) > 0 {
			return "", fmt.Errorf("refusing to start: repo settings would widen the sandbox\n  %s", strings.Join(bad, "\n  "))
		}
	}
	if cli.Version != nil {
		version, err = cli.Version(ctx)
		if err != nil {
			var ee *exec.Error
			if errors.As(err, &ee) {
				return "", fmt.Errorf("%s is not installed (looked for %q)", cli.Name, cli.Binary)
			}
			return "", fmt.Errorf("%s --version: %w", cli.Name, err)
		}
		if cli.SupportsVersion != nil && !cli.SupportsVersion(version) {
			return "", fmt.Errorf("%s %s is too old for this adapter", cli.Name, strings.TrimSpace(version))
		}
	}
	return strings.TrimSpace(version), nil
}
