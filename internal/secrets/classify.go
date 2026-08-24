package secrets

import (
	"regexp"
	"strings"
)

// MinSecretLen is rule (b): a value shorter than this is never a secret.
const MinSecretLen = 16

// publicPrefixes is rule (c): variables the build tooling ships to clients.
var publicPrefixes = []string{"EXPO_PUBLIC_", "NEXT_PUBLIC_", "VITE_", "REACT_APP_"}

// secretSuffixes is the suffix half of rule (a). `*_API_KEY` is implied by
// `*_KEY`; `*_PRIVATE*` is a contains-check handled separately.
var secretSuffixes = []string{"_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_API_KEY"}

// schemeRe matches the scheme and `://` of a URL (RFC 3986 scheme grammar).
var schemeRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)

// hostRe is a permissive hostname / IPv4 / bracketed-IPv6 literal.
var hostRe = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._~%-]+)$`)

// NameLooksSecret is rule (a) on the name alone: `*_KEY`, `*_SECRET`,
// `*_TOKEN`, `*_PASSWORD`, `*_API_KEY`, anything containing `_PRIVATE`, or
// membership in the built-in table. Comparison is case-sensitive; env
// names are upper-case by convention.
func NameLooksSecret(name string, table BuiltinTable) bool {
	if _, ok := table[name]; ok {
		return true
	}
	for _, s := range secretSuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return strings.Contains(name, "_PRIVATE")
}

// IsPublicName is rule (c): the name carries a client-bundle prefix.
func IsPublicName(name string) bool {
	for _, p := range publicPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// ParseURL is rule (d)'s explicit check. It reports whether value is
// `scheme://host...` with a non-empty host, and whether the authority
// carries userinfo (`scheme://user:pass@host`). Anything without a scheme
// or with an empty host (e.g. `file:///x`) is not a URL for this purpose.
func ParseURL(value string) (isURL, hasUserinfo bool) {
	m := schemeRe.FindString(value)
	if m == "" {
		return false, false
	}
	authority := value[len(m):]
	if i := strings.IndexAny(authority, "/?#"); i >= 0 {
		authority = authority[:i]
	}
	host := authority
	if i := strings.LastIndex(authority, "@"); i >= 0 {
		hasUserinfo = true
		host = authority[i+1:]
	}
	// Strip a port; for a bracketed IPv6 literal the port follows `]`.
	if strings.HasPrefix(host, "[") {
		if j := strings.Index(host, "]"); j >= 0 {
			host = host[:j+1]
		}
	} else if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	if host == "" || !hostRe.MatchString(host) {
		return false, false
	}
	return true, hasUserinfo
}

// Classify applies the classification rule from the design doc. A variable
// is a secret only if
//
//	(a) the name looks secret (NameLooksSecret with table), and
//	(b) the value is at least MinSecretLen bytes, and
//	(c) the name does not start with a public prefix (IsPublicName), and
//	(d) the value is not a URL (ParseURL).
//
// Everything else is a clear variable and is exported unchanged. A URL
// with userinfo is clear too; the Table records a WarnURLUserinfo for it.
func Classify(name, value string, table BuiltinTable) bool {
	if !NameLooksSecret(name, table) {
		return false
	}
	if len(value) < MinSecretLen {
		return false
	}
	if IsPublicName(name) {
		return false
	}
	if isURL, _ := ParseURL(value); isURL {
		return false
	}
	return true
}
