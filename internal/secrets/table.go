package secrets

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// envNameRe is the shape of an environment variable name.
var envNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Table is the classified view of a repo's root .env files: the secrets
// (with placeholders and resolved hosts), the clear variables, the
// warnings raised while classifying, and the files everything came from.
// All accessors return deterministic, name-ordered results.
type Table struct {
	secrets  []Secret
	clear    []Var
	warnings []Warning
	files    []string
	byName   map[string]int
	builtins BuiltinTable
}

// New classifies vars against builtins and builds a Table. When a name occurs
// more than once, the last one counts, as in Load's precedence. files is the
// list of source files (absolute paths) for Files(). Load is the usual
// entry point; New exists so callers and tests can build a table from
// values they already hold.
func New(vars []Var, files []string, builtins BuiltinTable) *Table {
	if builtins == nil {
		builtins = Builtins()
	}
	t := &Table{
		files:    append([]string(nil), files...),
		byName:   map[string]int{},
		builtins: builtins,
	}
	last := make(map[string]Var, len(vars))
	for _, v := range vars {
		last[v.Name] = v
	}
	sorted := make([]Var, 0, len(last))
	for _, v := range last {
		sorted = append(sorted, v)
	}
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	for _, v := range sorted {
		if _, userinfo := ParseURL(v.Value); userinfo {
			t.warnings = append(t.warnings, Warning{
				Kind:    WarnURLUserinfo,
				Name:    v.Name,
				Message: v.Name + " is a URL with embedded credentials; it is exported in clear and not protected",
			})
		}
		if !Classify(v.Name, v.Value, builtins) {
			t.clear = append(t.clear, v)
			continue
		}
		s := Secret{
			Name:        v.Name,
			Value:       v.Value,
			Placeholder: Placeholder(v.Name),
			Source:      v.Source,
		}
		if b, ok := builtins[v.Name]; ok {
			hosts, resolved := b.resolve(varsBeside(vars, v))
			s.Hosts = hosts
			if !resolved {
				t.warnings = append(t.warnings, Warning{
					Kind:    WarnUnbound,
					Name:    v.Name,
					Message: v.Name + " has no binding: " + b.FromURL[0] + " (or a *" + b.FromURL[0] + " variable) was not found in the file that sets it, so it will never be substituted; `openclose bind` can name the host",
				})
			}
		}
		t.byName[s.Name] = len(t.secrets)
		t.secrets = append(t.secrets, s)
	}
	return t
}

// varsBeside returns the variables of the files that set secret to the value
// in effect. Only those may say where the value goes: any other .env file,
// committed by whoever, could send it to a host of its choice. A template
// never may.
func varsBeside(vars []Var, secret Var) map[string]string {
	trusted := map[string]bool{}
	for _, v := range vars {
		if v.Name == secret.Name && v.Value == secret.Value && !looksLikeTemplate(v.Source) {
			trusted[v.Source] = true
		}
	}
	out := map[string]string{}
	for _, v := range vars {
		if trusted[v.Source] {
			out[v.Name] = v.Value
		}
	}
	return out
}

// Secrets returns the classified secrets ordered by name. The slice is a
// copy; Hosts slices are shared and must not be mutated.
func (t *Table) Secrets() []Secret {
	return append([]Secret(nil), t.secrets...)
}

// ClearVars returns the non-secret variables ordered by name.
func (t *Table) ClearVars() []Var {
	return append([]Var(nil), t.clear...)
}

// Clear returns the non-secret variables as a name → value map.
func (t *Table) Clear() map[string]string {
	m := make(map[string]string, len(t.clear))
	for _, v := range t.clear {
		m[v.Name] = v.Value
	}
	return m
}

// Warnings returns the warnings raised during classification, in name order.
func (t *Table) Warnings() []Warning {
	return append([]Warning(nil), t.warnings...)
}

// Files returns the absolute paths of the files the table was read from,
// in load-precedence order.
func (t *Table) Files() []string {
	return append([]string(nil), t.files...)
}

// ByName looks up a secret by variable name.
func (t *Table) ByName(name string) (Secret, bool) {
	i, ok := t.byName[name]
	if !ok {
		return Secret{}, false
	}
	return t.secrets[i], true
}

// ByPlaceholder looks up a secret by its placeholder (OC_SECRET_<NAME>).
func (t *Table) ByPlaceholder(ph string) (Secret, bool) {
	if !strings.HasPrefix(ph, PlaceholderPrefix) {
		return Secret{}, false
	}
	return t.ByName(strings.TrimPrefix(ph, PlaceholderPrefix))
}

// Bind adds host to the secret's binding, as `openclose bind NAME host
// [--body]` does once the policy is applied. It validates host with
// ValidateBinding, refuses names that can never be bound (AWS SigV4
// credentials, ErrNeverBindable) and names not in the table
// (ErrUnknownSecret, which callers applying a global policy to a repo
// that lacks the variable may choose to skip). Adding an already-present
// host is a no-op; body only ever turns Body on.
func (t *Table) Bind(name, host string, body bool) error {
	if !envNameRe.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrNotASecretName, name)
	}
	if err := ValidateBinding(host); err != nil {
		return fmt.Errorf("bind %s: %w", name, err)
	}
	if t.builtins.NeverBind(name) {
		return fmt.Errorf("bind %s: %w: AWS credentials sign requests (SigV4) and are never sent verbatim", name, ErrNeverBindable)
	}
	i, ok := t.byName[name]
	if !ok {
		return fmt.Errorf("bind %s: %w in %s", name, ErrUnknownSecret, t.filesDesc())
	}
	s := &t.secrets[i]
	if !containsString(s.Hosts, host) {
		s.Hosts = append(append([]string(nil), s.Hosts...), host)
	}
	if body {
		s.Body = true
	}
	return nil
}

// BindingHosts returns every host any secret is bound to, deduplicated and
// sorted; it seeds the CLI egress allowlist.
func (t *Table) BindingHosts() []string {
	seen := map[string]bool{}
	for _, s := range t.secrets {
		for _, h := range s.Hosts {
			seen[h] = true
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func (t *Table) filesDesc() string {
	if len(t.files) == 0 {
		return "no .env files"
	}
	names := make([]string, len(t.files))
	for i, f := range t.files {
		names[i] = baseName(f)
	}
	return strings.Join(names, ", ")
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
