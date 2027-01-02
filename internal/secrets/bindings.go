package secrets

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Binding describes how a built-in secret name resolves to hosts.
//
// Exactly one of Hosts, FromURL or NeverBind is meaningful:
//   - Hosts: static exact hosts.
//   - FromURL: the host is taken from the URL held in the first variable
//     named here that is present in a file that also sets the secret; if none is, any variable whose name ends
//     with the first entry (e.g. EXPO_PUBLIC_SUPABASE_URL for SUPABASE_URL)
//     is tried in name order; if still nothing, Fallback is used; if that is
//     empty too the secret stays unbound and a WarnUnbound is recorded.
//   - NeverBind: the name is a secret (deny-read, scanned) but has no host
//     and can never be bound, because the credential is used for request
//     signing (AWS SigV4) rather than sent verbatim.
type Binding struct {
	Hosts     []string
	FromURL   []string
	Fallback  []string
	NeverBind bool
}

// BuiltinTable maps a variable name to its binding rule.
type BuiltinTable map[string]Binding

// Builtins returns the built-in binding table from the design doc. A fresh
// copy is returned each call so callers may extend it.
func Builtins() BuiltinTable {
	stripe := Binding{Hosts: []string{"api.stripe.com"}}
	github := Binding{Hosts: []string{"github.com", "api.github.com"}}
	supabase := Binding{FromURL: []string{"SUPABASE_URL"}}
	stream := Binding{FromURL: []string{"STREAM_API_URL"}, Fallback: []string{"chat.stream-io-api.com"}}
	aws := Binding{NeverBind: true}
	return BuiltinTable{
		"ANTHROPIC_API_KEY":         {Hosts: []string{"api.anthropic.com"}},
		"OPENAI_API_KEY":            {Hosts: []string{"api.openai.com"}},
		"STRIPE_SECRET_KEY":         stripe,
		"STRIPE_KEY":                stripe,
		"STRIPE_WEBHOOK_SECRET":     stripe,
		"GITHUB_TOKEN":              github,
		"GH_TOKEN":                  github,
		"SUPABASE_SERVICE_ROLE_KEY": supabase,
		"SUPABASE_ANON_KEY":         supabase,
		"SUPABASE_KEY":              supabase,
		"STREAM_API_SECRET":         stream,
		"STREAM_API_KEY":            stream,
		"SLACK_BOT_TOKEN":           {Hosts: []string{"slack.com"}},
		"SENDGRID_API_KEY":          {Hosts: []string{"api.sendgrid.com"}},
		"TWILIO_AUTH_TOKEN":         {Hosts: []string{"api.twilio.com"}},
		"AWS_ACCESS_KEY_ID":         aws,
		"AWS_SECRET_ACCESS_KEY":     aws,
		"AWS_SESSION_TOKEN":         aws,
	}
}

// NeverBind reports whether name is a built-in secret that must never be
// bound to a host (AWS SigV4 credentials).
func (t BuiltinTable) NeverBind(name string) bool {
	return t[name].NeverBind
}

// resolve returns the hosts for a built-in name given the variables that may
// name one (see varsBeside). ok is false when the name has a FromURL rule that
// could not be satisfied.
func (b Binding) resolve(vars map[string]string) (hosts []string, ok bool) {
	if b.NeverBind {
		return nil, true
	}
	if len(b.FromURL) == 0 {
		return append([]string(nil), b.Hosts...), true
	}
	for _, n := range b.FromURL {
		if h := hostOfURL(vars[n]); h != "" {
			return []string{h}, true
		}
	}
	// Suffix fallback: EXPO_PUBLIC_SUPABASE_URL, NEXT_PUBLIC_SUPABASE_URL…
	suffix := b.FromURL[0]
	names := make([]string, 0, len(vars))
	for n := range vars {
		if n != suffix && strings.HasSuffix(n, suffix) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		if h := hostOfURL(vars[n]); h != "" {
			return []string{h}, true
		}
	}
	if len(b.Fallback) > 0 {
		return append([]string(nil), b.Fallback...), true
	}
	return nil, false
}

// hostOfURL returns the lower-cased hostname of a URL value, or "" if the
// value is not a URL with a host.
func hostOfURL(v string) string {
	if isURL, _ := ParseURL(v); !isURL {
		return ""
	}
	u, err := url.Parse(v)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// multiTenantApexes are hosting apexes where a wildcard would cover every
// tenant of the provider. A wildcard binding on any of these is refused;
// exact hosts on them are fine.
var multiTenantApexes = map[string]bool{
	"amazonaws.com":     true,
	"supabase.co":       true,
	"cloudfront.net":    true,
	"azurewebsites.net": true,
	"herokuapp.com":     true,
	"vercel.app":        true,
	"github.io":         true,
	"netlify.app":       true,
	"pages.dev":         true,
	"workers.dev":       true,
}

// MultiTenantApexes returns the wildcard denylist, sorted.
func MultiTenantApexes() []string {
	out := make([]string, 0, len(multiTenantApexes))
	for a := range multiTenantApexes {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// publicSuffixes2 is a small set of two-label public suffixes so that
// `*.co.uk` is refused like `*.com`. The full PSL is deliberately not
// embedded; single-label apexes are always refused for wildcards.
var publicSuffixes2 = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true, "me.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"co.nz": true, "co.jp": true, "co.kr": true, "co.in": true, "co.za": true,
	"com.br": true, "com.mx": true, "com.ar": true, "com.cn": true, "com.tw": true,
	"com.sg": true, "com.hk": true,
}

// Sentinel errors for host validation and binding.
var (
	ErrBadHost        = errors.New("invalid host")
	ErrMultiTenant    = errors.New("wildcard on a multi-tenant apex is not allowed")
	ErrPublicSuffix   = errors.New("wildcard directly on a public suffix is not allowed")
	ErrNeverBindable  = errors.New("secret cannot be bound to a host")
	ErrUnknownSecret  = errors.New("no such secret")
	ErrNotASecretName = errors.New("not a valid environment variable name")
)

// ValidateHost checks a host as used in bindings and allow lines: a
// lower-case DNS name with no scheme, path, port, userinfo or whitespace,
// optionally prefixed by exactly one `*.` wildcard label.
func ValidateHost(host string) error {
	if host == "" {
		return fmt.Errorf("%w: empty", ErrBadHost)
	}
	if len(host) > 253 {
		return fmt.Errorf("%w: %q is too long", ErrBadHost, host)
	}
	if strings.Contains(host, "://") {
		return fmt.Errorf("%w: %q has a scheme; give a bare host", ErrBadHost, host)
	}
	if strings.ContainsAny(host, "/?#") {
		return fmt.Errorf("%w: %q has a path; give a bare host", ErrBadHost, host)
	}
	if strings.Contains(host, "@") {
		return fmt.Errorf("%w: %q has userinfo; give a bare host", ErrBadHost, host)
	}
	if strings.Contains(host, ":") {
		return fmt.Errorf("%w: %q has a port; give a bare host", ErrBadHost, host)
	}
	if strings.ContainsAny(host, " \t\r\n") {
		return fmt.Errorf("%w: %q contains whitespace", ErrBadHost, host)
	}
	if host != strings.ToLower(host) {
		return fmt.Errorf("%w: %q must be lower-case", ErrBadHost, host)
	}
	rest := host
	if strings.HasPrefix(rest, "*.") {
		rest = rest[2:]
	}
	if strings.Contains(rest, "*") {
		return fmt.Errorf("%w: %q: only a single leading `*.` wildcard label is allowed", ErrBadHost, host)
	}
	if rest == "" {
		return fmt.Errorf("%w: %q has no apex", ErrBadHost, host)
	}
	for _, label := range strings.Split(rest, ".") {
		if label == "" {
			return fmt.Errorf("%w: %q has an empty label", ErrBadHost, host)
		}
		if len(label) > 63 {
			return fmt.Errorf("%w: %q has a label longer than 63 bytes", ErrBadHost, host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%w: %q has a label starting or ending with '-'", ErrBadHost, host)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("%w: %q contains %q", ErrBadHost, host, c)
			}
		}
	}
	return nil
}

// IsWildcard reports whether host starts with the `*.` wildcard label.
func IsWildcard(host string) bool { return strings.HasPrefix(host, "*.") }

// ValidateBinding is ValidateHost plus the binding-specific rule: a
// wildcard may not sit on a multi-tenant apex (MultiTenantApexes) nor
// directly on a public suffix (`*.com`, `*.co.uk`). Exact hosts on those
// apexes are accepted.
func ValidateBinding(host string) error {
	if err := ValidateHost(host); err != nil {
		return err
	}
	if !IsWildcard(host) {
		return nil
	}
	apex := host[2:]
	if multiTenantApexes[apex] {
		return fmt.Errorf("%w: %q covers every tenant of %s; bind the exact host instead", ErrMultiTenant, host, apex)
	}
	if !strings.Contains(apex, ".") || publicSuffixes2[apex] {
		return fmt.Errorf("%w: %q", ErrPublicSuffix, host)
	}
	return nil
}

// HostMatches reports whether host is covered by pattern: an exact
// (case-insensitive) match, or, for `*.apex`, exactly one extra label in
// front of apex. `api.stripe.com` matches `*.stripe.com`; `a.b.stripe.com`
// and `stripe.com` itself do not.
func HostMatches(pattern, host string) bool {
	pattern = strings.ToLower(pattern)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !IsWildcard(pattern) {
		return pattern == host
	}
	apex := pattern[2:]
	if !strings.HasSuffix(host, "."+apex) {
		return false
	}
	label := host[:len(host)-len(apex)-1]
	return label != "" && !strings.Contains(label, ".")
}

// HostAllowed reports whether host matches any of patterns.
func HostAllowed(patterns []string, host string) bool {
	for _, p := range patterns {
		if HostMatches(p, host) {
			return true
		}
	}
	return false
}
