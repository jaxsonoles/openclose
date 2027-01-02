package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/jaxsonoles/openclose/internal/audit"
	"github.com/jaxsonoles/openclose/internal/paths"
	"github.com/jaxsonoles/openclose/internal/policy"
	"github.com/jaxsonoles/openclose/internal/proxy"
	"github.com/jaxsonoles/openclose/internal/secrets"
)

// proxySecrets converts the secrets table into what the proxy consumes.
// This is the only place the two packages meet.
func proxySecrets(tbl *secrets.Table) proxy.StaticSecrets {
	var out proxy.StaticSecrets
	for _, s := range tbl.Secrets() {
		out = append(out, proxy.Secret{
			Name:        s.Name,
			Value:       s.Value,
			Placeholder: s.Placeholder,
			Hosts:       s.Hosts,
			Body:        s.Body,
		})
	}
	return out
}

// proxyPatterns converts the egress patterns. A pattern that matches one
// of the CLI's own credential prefixes (Claude: sk-ant-) is additionally
// allowed toward every CLI host: the CLI authenticates to its vendor with
// that credential (OAuth refresh on platform.claude.com, MCP proxy…) and
// scrubbing it there breaks the CLI itself.
func proxyPatterns(cliHosts, credentialPrefixes []string) []proxy.Pattern {
	var out []proxy.Pattern
	for _, p := range secrets.Patterns() {
		hosts := append([]string(nil), p.Hosts...)
		for _, prefix := range credentialPrefixes {
			if p.Regexp.MatchString(prefix + strings.Repeat("A", 40)) {
				hosts = append(hosts, cliHosts...)
				break
			}
		}
		out = append(out, proxy.Pattern{Name: p.Name, Regexp: p.Regexp, Hosts: hosts, LogOnly: p.LogOnly})
	}
	return out
}

// testProxyOptions, when non-nil, adjusts the proxy options before start.
// Only the e2e build tag sets it (testhooks_e2e.go); release builds
// never read test env vars.
var testProxyOptions func(*proxy.Options)

// firewall is a running proxy plus its audit store.
type firewall struct {
	Proxy   *proxy.Proxy
	Store   *audit.Store
	Session string
	Addr    string
}

// startFirewall ensures the state dirs and CA exist, opens the audit log,
// and starts the proxy. cliHosts are the agent CLI's own API hosts.
func startFirewall(tbl *secrets.Table, pol policy.Policy, cliHosts, credentialPrefixes []string, listen string) (*firewall, error) {
	if err := paths.EnsureDirs(); err != nil {
		return nil, fmt.Errorf("state dirs: %w", err)
	}
	store, err := audit.Open(paths.AuditDB())
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	session := audit.NewSessionID()
	opts := proxy.Options{
		ListenAddr:     listen,
		Secrets:        proxySecrets(tbl),
		Patterns:       proxyPatterns(cliHosts, credentialPrefixes),
		CLIHosts:       cliHosts,
		PlainHTTPHosts: pol.AllowHTTP,
		Session:        session,
		Recorder:       store,
		Logger:         log.New(os.Stderr, "openclose: ", 0),
	}
	if testProxyOptions != nil {
		testProxyOptions(&opts)
	}
	p, err := proxy.New(opts)
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("proxy: %w", err)
	}
	addr, err := p.Start()
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("proxy: %w", err)
	}
	return &firewall{Proxy: p, Store: store, Session: session, Addr: addr}, nil
}

func (f *firewall) Close(ctx context.Context) {
	_ = f.Proxy.Close(ctx)
	_ = f.Store.Close()
}
