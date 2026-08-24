package secrets

import "regexp"

// Pattern is one egress credential shape the proxy scans for regardless of
// whether the value came from a .env file.
//
// Precedence: a value that is a named secret in the Table is handled by the
// named-secret rule (its binding wins); only values not in the table fall
// through to pattern matching. The proxy enforces that order; this package
// merely publishes the shapes.
type Pattern struct {
	// Name is a stable identifier used in log rows.
	Name string
	// Regexp matches the credential shape.
	Regexp *regexp.Regexp
	// Hosts are the exact hosts a hit may travel to. Empty with LogOnly
	// false means the hit is refused everywhere (AWS access keys).
	Hosts []string
	// LogOnly hits are recorded in the audit log but never refused or
	// scrubbed (JWTs, private-key blocks).
	LogOnly bool
}

var patterns = []Pattern{
	{
		Name:   "github-token",
		Regexp: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
		Hosts:  []string{"github.com", "api.github.com"},
	},
	{
		Name:   "stripe-key",
		Regexp: regexp.MustCompile(`\bsk_(live|test)_[A-Za-z0-9]{16,}\b`),
		Hosts:  []string{"api.stripe.com"},
	},
	{
		Name:   "anthropic-key",
		Regexp: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
		Hosts:  []string{"api.anthropic.com"},
	},
	{
		Name:   "slack-token",
		Regexp: regexp.MustCompile(`\bxox[bpa]-[A-Za-z0-9-]{10,}\b`),
		Hosts:  []string{"slack.com"},
	},
	{
		// No hosts: SigV4 signs requests, so a raw AKIA key never has a
		// legitimate destination. Refused everywhere.
		Name:   "aws-access-key",
		Regexp: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	},
	{
		// header.payload.signature, base64url; the header segment of any
		// JWT encodes `{"` and so starts with eyJ.
		Name:    "jwt",
		Regexp:  regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
		LogOnly: true,
	},
	{
		Name:    "private-key",
		Regexp:  regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
		LogOnly: true,
	},
}

// Patterns returns the egress pattern list in a fixed order. The slice is
// a fresh copy; the compiled regexps are shared and safe for concurrent use.
func Patterns() []Pattern {
	return append([]Pattern(nil), patterns...)
}
