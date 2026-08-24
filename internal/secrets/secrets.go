// Package secrets discovers and classifies secrets in the repo's root .env
// files, assigns each a placeholder, and resolves the exact host(s) each
// one may be revealed to.
//
// Vocabulary (design doc, "Vocabulary"):
//   - Secret: a named value in root .env files meeting the classification rule.
//   - Placeholder: OC_SECRET_<NAME>, the value the agent sees.
//   - Binding: the exact host a secret may be substituted toward. No binding
//     means the secret is never substituted (AWS keys are the canonical case).
package secrets

// Placeholder prefix. Every placeholder is PlaceholderPrefix + Name.
const PlaceholderPrefix = "OC_SECRET_"

// Secret is one classified variable from a .env file.
type Secret struct {
	// Name is the environment variable name, e.g. STRIPE_SECRET_KEY.
	Name string
	// Value is the real value. Never logged, never leaves the host except
	// toward a bound host.
	Value string
	// Placeholder is PlaceholderPrefix + Name.
	Placeholder string
	// Hosts is the list of exact hosts (or permitted single-tenant wildcards
	// such as "*.stripe.com") this secret may be revealed to. Empty means
	// never substituted.
	Hosts []string
	// Body reports whether substitution inside request bodies is allowed
	// (off by default; enabled per secret with `openclose bind NAME host --body`).
	Body bool
	// Source is the file the variable was read from (basename, e.g. ".env").
	Source string
}

// Placeholder returns the placeholder for an environment variable name.
func Placeholder(name string) string { return PlaceholderPrefix + name }

// Var is one raw variable read from a .env file, before classification.
type Var struct {
	// Name is the environment variable name.
	Name string
	// Value is the raw value. Never logged.
	Value string
	// Source is the basename of the file the value came from (e.g. ".env").
	Source string
}

// Warning is a non-fatal finding from classification that `doctor`
// surfaces. It never carries a secret value.
type Warning struct {
	// Kind is a stable identifier; see the Warn* constants.
	Kind string
	// Name is the variable the warning is about.
	Name string
	// Message is a short human-readable explanation.
	Message string
}

// Warning kinds.
const (
	// WarnURLUserinfo: a value is a URL embedding credentials
	// (scheme://user:pass@host). It is exported in clear and not protected.
	WarnURLUserinfo = "url-userinfo"
	// WarnUnbound: a built-in secret whose binding host could not be
	// resolved (e.g. SUPABASE_URL missing), so it is never substituted.
	WarnUnbound = "unbound"
)
