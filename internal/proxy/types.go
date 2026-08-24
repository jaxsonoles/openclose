// Package proxy is the MITM secret firewall. It sits as the upstream
// HTTPS proxy that the agent CLI's own sandbox tunnels through.
//
// It never imports internal/secrets. Secrets arrive through SecretSource;
// cmd/openclose does the conversion from the secrets package's table.
package proxy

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
