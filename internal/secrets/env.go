package secrets

import (
	"sort"
	"strings"
)

// SandboxEnv is the variable every openclose session exports so policy
// commands and nested runs can tell they are inside a session.
const SandboxEnv = "OC_SANDBOX"

// Environ returns the environment the agent CLI is exec'd with, built from
// base (usually os.Environ()):
//
//   - every secret is set to its placeholder, overriding any value already
//     in base: the agent must never see a real value even if the parent
//     shell exported it;
//   - every clear variable from the .env files is added only if base does
//     not already define it (dotenv convention: the shell wins);
//   - OC_SANDBOX=1 is set.
//
// base is not modified. The result is sorted by name, so it is
// deterministic regardless of base's order. A base entry without `=` is
// dropped.
func (t *Table) Environ(base []string) []string {
	env := make(map[string]string, len(base)+len(t.secrets)+len(t.clear)+1)
	for _, kv := range base {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		env[k] = v
	}
	for _, v := range t.clear {
		if _, present := env[v.Name]; !present {
			env[v.Name] = v.Value
		}
	}
	for _, s := range t.secrets {
		env[s.Name] = s.Placeholder
	}
	env[SandboxEnv] = "1"

	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}

// PlaceholderMap returns placeholder → real value for every secret. The
// proxy's substitution and scan tables are built from this.
func (t *Table) PlaceholderMap() map[string]string {
	m := make(map[string]string, len(t.secrets))
	for _, s := range t.secrets {
		m[s.Placeholder] = s.Value
	}
	return m
}

// Redact replaces every occurrence of a real secret value in s with that
// secret's placeholder, longest value first so a value that contains
// another is not half-redacted. Use it on anything that might be logged or
// shown: errors, command output, diagnostics.
func (t *Table) Redact(s string) string {
	if len(t.secrets) == 0 || s == "" {
		return s
	}
	ordered := append([]Secret(nil), t.secrets...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return len(ordered[i].Value) > len(ordered[j].Value)
	})
	for _, sec := range ordered {
		if sec.Value == "" {
			continue
		}
		s = strings.ReplaceAll(s, sec.Value, sec.Placeholder)
	}
	return s
}
