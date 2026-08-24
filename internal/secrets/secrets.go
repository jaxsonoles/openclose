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
