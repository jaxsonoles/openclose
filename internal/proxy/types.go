// Package proxy is the MITM secret firewall. It sits as the upstream
// HTTPS proxy that the agent CLI's own sandbox tunnels through.
//
// It never imports internal/secrets. Secrets arrive through SecretSource;
// cmd/openclose does the conversion from the secrets package's table.
package proxy

import (
	"context"
	"crypto/x509"
	"log"
	"net"
	"regexp"

	"github.com/jaxsonoles/openclose/internal/audit"
)

// Secret is one bound secret as the proxy sees it.
type Secret struct {
	// Name is the env var name; used in log rows and 403 bodies (never the value).
	Name string
	// Value is the real value to substitute / scan for.
	Value string
	// Placeholder is the token the agent sees (OC_SECRET_<NAME>).
	Placeholder string
	// Hosts is the exact hosts (or permitted single-tenant "*.apex" wildcards)
	// this secret may be revealed to. Empty: never substituted.
	Hosts []string
	// Body allows substitution inside request bodies.
	Body bool
}

// SecretSource provides the current secret table. Implementations must
// return a deterministic order (scrub picks the first name for duplicate
// values).
type SecretSource interface {
	Secrets() []Secret
}

// StaticSecrets is a SecretSource over a fixed slice.
type StaticSecrets []Secret

// Secrets implements SecretSource.
func (s StaticSecrets) Secrets() []Secret { return []Secret(s) }

// Pattern is a named egress pattern (design doc, "Pattern hit"): a regexp
// the proxy scans for in addition to secret values.
//
// Hosts lists where a match may travel (exact host or single-tenant
// "*.apex" wildcard). Empty Hosts means a match is refused everywhere
// except toward CLI hosts, where it is scrubbed to OC_PATTERN_<NAME>.
// LogOnly patterns never block: a hit is recorded as "pattern:<name>".
type Pattern struct {
	Name    string
	Regexp  *regexp.Regexp
	Hosts   []string
	LogOnly bool
}

// Recorder receives one audit row per request (or per refused request or
// TLS handshake failure). *audit.Store satisfies it.
type Recorder interface {
	Append(ctx context.Context, row *audit.Row) error
}

// Options configures a Proxy. Zero values take the defaults noted.
type Options struct {
	// ListenAddr is the address to bind; default "127.0.0.1:0".
	ListenAddr string
	// Secrets provides the secret table; nil means no secrets.
	Secrets SecretSource
	// Patterns are the named egress patterns.
	Patterns []Pattern
	// CLIHosts are the agent CLI's own API hosts (e.g. api.anthropic.com):
	// real values toward them are scrubbed to placeholders.
	CLIHosts []string
	// PlainHTTPHosts are the hosts (patterns as in Secret.Hosts) that may
	// get secrets over unencrypted http. Loopback always may.
	PlainHTTPHosts []string
	// Session is the ULID of this openclose run, written to every row.
	Session string
	// Recorder receives audit rows; nil disables auditing.
	Recorder Recorder
	// Logger receives one-line warnings; nil means stderr.
	Logger *log.Logger
	// CA file locations; empty values default to paths.CAKeyFile() etc.
	CAKeyFile, CACertFile, CABundleFile string
	// UpstreamRootCAs replaces the system pool for upstream verification.
	// Tests use it to trust an httptest server.
	UpstreamRootCAs *x509.CertPool
	// HostMap rewrites a destination host (lowercase, no port) to a dial
	// address ("ip:port"). Mapped hosts skip the private-address check.
	// Tests only.
	HostMap map[string]string
	// DialOverride, if set, replaces the upstream TCP dialer entirely
	// (after the private-address check and HostMap rewrite).
	DialOverride func(ctx context.Context, network, addr string) (net.Conn, error)
	// MaxBodyBytes is the request-body buffering cap; default 8 MiB.
	MaxBodyBytes int64
}
