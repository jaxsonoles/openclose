package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/jaxsonoles/openclose/internal/adapter"
	"github.com/jaxsonoles/openclose/internal/audit"
	"github.com/jaxsonoles/openclose/internal/doctor"
	"github.com/jaxsonoles/openclose/internal/paths"
	"github.com/jaxsonoles/openclose/internal/probe"
	"github.com/jaxsonoles/openclose/internal/settings"
)

// doctorProbe controls whether doctor runs the live enforcement probe for
// each installed CLI (never cached; costs a model turn for Claude).
var doctorProbe = true

func init() {
	doctorCLIChecks = cliChecks
}

// cliChecks runs the adapter-dependent checks for every registered,
// installed CLI: version, hostile repo settings, required binaries,
// settings drift (with --ack-drift), TLS failures, and the live probe.
func cliChecks(ctx context.Context, root string, ackDrift bool) doctor.Report {
	var r doctor.Report
	names := adapter.Names()
	sort.Strings(names)
	for _, name := range names {
		cli, err := adapter.Lookup(name)
		if err != nil || name == "fakecli" {
			continue
		}
		if _, err := exec.LookPath(cli.Binary); err != nil {
			r.Checks = append(r.Checks, doctor.Check{Name: name, OK: true, Level: doctor.Info, Detail: "not installed"})
			continue
		}
		r.Checks = append(r.Checks, checkVersion(ctx, cli)...)
		if cli.Experimental {
			r.Checks = append(r.Checks, doctor.Check{Name: name + " adapter", OK: false, Level: doctor.Warn,
				Detail: "experimental: sandbox contract not verified on this machine", Hint: cli.Notes})
			continue
		}
		r.Checks = append(r.Checks, checkHostile(cli, root), checkRequired(cli))
		r.Checks = append(r.Checks, checkDrift(cli, root, ackDrift)...)
		if doctorProbe {
			r.Checks = append(r.Checks, checkProbe(ctx, cli, root))
		}
	}
	r.Checks = append(r.Checks, checkTLSFailures(ctx))
	return r
}

func checkVersion(ctx context.Context, cli *adapter.CLI) []doctor.Check {
	c := doctor.Check{Name: cli.Name + " version", Level: doctor.Fatal}
	v, err := cli.Version(ctx)
	if err != nil {
		c.Detail = err.Error()
		return []doctor.Check{c}
	}
	v = strings.TrimSpace(v)
	c.Detail = v
	if cli.SupportsVersion != nil && !cli.SupportsVersion(v) {
		c.Hint = "too old for this adapter's settings keys; upgrade " + cli.Name
		return []doctor.Check{c}
	}
	c.OK = true
	return []doctor.Check{c}
}

func checkHostile(cli *adapter.CLI, root string) doctor.Check {
	c := doctor.Check{Name: cli.Name + " repo settings", Level: doctor.Fatal, OK: true, Detail: "no sandbox overrides"}
	if cli.HostileSettings == nil {
		return c
	}
	bad, err := cli.HostileSettings(root)
	if err != nil {
		c.OK = false
		c.Detail = err.Error()
		return c
	}
	if len(bad) > 0 {
		c.OK = false
		c.Detail = strings.Join(bad, "; ")
		c.Hint = "run refuses while these are present"
	}
	return c
}

func checkRequired(cli *adapter.CLI) doctor.Check {
	c := doctor.Check{Name: cli.Name + " sandbox deps", Level: doctor.Fatal, OK: true}
	var have, missing []string
	for _, b := range cli.RequiredBinaries {
		if _, err := exec.LookPath(b); err == nil {
			have = append(have, b)
		} else if b == "socat" {
			have = append(have, "socat (openclose shim)")
		} else {
			missing = append(missing, b)
		}
	}
	c.Detail = strings.Join(have, ", ")
	if len(missing) > 0 {
		c.OK = false
		c.Detail = "missing " + strings.Join(missing, ", ")
		c.Hint = "install with apt"
	}
	return c
}

func checkDrift(cli *adapter.CLI, root string, ack bool) []doctor.Check {
	c := doctor.Check{Name: cli.Name + " settings drift", Level: doctor.Fatal, OK: true}
	now, err := settings.HashFiles(cli.SettingsFilesFor(root))
	if err != nil {
		c.OK = false
		c.Detail = err.Error()
		return []doctor.Check{c}
	}
	if ack {
		if err := settings.Acknowledge(cli.Name, now); err != nil {
			c.OK = false
			c.Detail = "acknowledge: " + err.Error()
			return []doctor.Check{c}
		}
		c.Detail = "acknowledged: current settings are the new baseline"
		return []doctor.Check{c}
	}
	changes, err := settings.Check(cli, now)
	if err != nil {
		c.OK = false
		c.Detail = err.Error()
		return []doctor.Check{c}
	}
	if len(changes) == 0 {
		c.Detail = "none since last session"
		return []doctor.Check{c}
	}
	var lines []string
	for _, ch := range changes {
		lines = append(lines, ch.String())
	}
	c.Detail = strings.Join(lines, "; ")
	if settings.Refuses(changes) {
		c.OK = false
		c.Hint = "review the files, then `openclose doctor --ack-drift`"
	}
	return []doctor.Check{c}
}

func checkProbe(ctx context.Context, cli *adapter.CLI, root string) doctor.Check {
	c := doctor.Check{Name: cli.Name + " live probe", Level: doctor.Fatal}
	tbl, pol, err := loadTable(root)
	if err != nil {
		c.Detail = err.Error()
		return c
	}
	if err := paths.EnsureDirs(); err != nil {
		c.Detail = err.Error()
		return c
	}
	// No proxy is running under doctor: the probe's canary dials public
	// targets directly (private ones refused) for the CLI's own API turn.
	cfg := buildSession(cli, root, "", tbl, pol)
	shimDir, err := ensureRequiredBinaries(cli)
	if err != nil {
		c.Detail = err.Error()
		return c
	}
	res, err := probe.Run(ctx, cli, cfg, probe.RunOptions{Env: prependPath(os.Environ(), shimDir)})
	if err != nil {
		c.Detail = err.Error()
		return c
	}
	c.Detail = fmt.Sprintf("%s", res.Duration.Round(100*time.Millisecond))
	if !res.Passed {
		c.Detail += ": " + strings.Join(res.Failures, "; ")
		if out := strings.TrimSpace(string(res.Stdout)); out != "" {
			c.Hint = "cli output: " + truncate(out, 600)
		}
		return c
	}
	c.OK = true
	if len(res.Notes) > 0 {
		c.Detail += " (" + strings.Join(res.Notes, "; ") + ")"
	}
	return c
}

// checkTLSFailures lists tools that rejected the openclose CA in the last
// day, with the env var to check.
func checkTLSFailures(ctx context.Context) doctor.Check {
	c := doctor.Check{Name: "tls failures (24h)", Level: doctor.Warn, OK: true, Detail: "none"}
	if _, err := os.Stat(paths.AuditDB()); err != nil {
		return c
	}
	store, err := audit.Open(paths.AuditDB())
	if err != nil {
		return c
	}
	defer store.Close()
	rows, err := store.Query(ctx, audit.Filter{Outcomes: []audit.Outcome{audit.TLSFailed}, Since: time.Now().Add(-24 * time.Hour), Limit: 200})
	if err != nil || len(rows) == 0 {
		return c
	}
	byClient := map[string]int{}
	for _, r := range rows {
		k := r.Client
		if k == "" {
			k = "unknown"
		}
		byClient[k]++
	}
	var parts []string
	for k, n := range byClient {
		parts = append(parts, fmt.Sprintf("%s ×%d (%s)", k, n, caHint(k)))
	}
	sort.Strings(parts)
	c.OK = false
	c.Detail = strings.Join(parts, ", ")
	c.Hint = "the named tool did not trust the openclose CA; the env var in brackets is the one it reads"
	return c
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func caHint(client string) string {
	switch {
	case strings.HasPrefix(client, "git"):
		return "GIT_SSL_CAINFO"
	case strings.HasPrefix(client, "node"), strings.HasPrefix(client, "npm"):
		return "NODE_EXTRA_CA_CERTS"
	case strings.HasPrefix(client, "python"), strings.HasPrefix(client, "pip"):
		return "REQUESTS_CA_BUNDLE / PIP_CERT / SSL_CERT_FILE"
	case strings.HasPrefix(client, "java"):
		return "unsupported: needs a truststore import"
	case strings.HasPrefix(client, "curl"):
		return "CURL_CA_BUNDLE"
	}
	return "SSL_CERT_FILE"
}
