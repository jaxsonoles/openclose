package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Synthetic values only. Every "key" below is fabricated for the tests.
const (
	fakeServiceRole = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.FAKEsignatureFAKEsignature"
	fakeAnon        = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.FAKEsignatureFAKEsignatureAnon"
	fakeStripeEnv   = "sk_test_FAKE0000000000000000000000dotenv"
	fakeStripeLocal = "sk_test_FAKE0000000000000000000000local"
	fakeWebhook     = "whsec_FAKE0000000000000000000000"
	fakeStreamKey   = "streamkeyFAKE0000000000"
	fakeStreamSec   = "streamsecretFAKE0000000000000"
	fakeAWSID       = "AKIAFAKEFAKEFAKEFAKE"
	fakeAWSSecret   = "FAKEawsSecretAccessKey0000000000000000000"
	fakePrivate     = "somethingprivateFAKE000000"
	fakeDBURL       = "postgres://postgres:hunter2hunter2@db.abcdefghij.supabase.co:5432/postgres"
	fakeSentry      = "https://FAKEpublickey@o123.ingest.sentry.io/456"
)

var acmeEnv = strings.Join([]string{
	"# acme-shaped fixture",
	"APP_ENV=development",
	"EXPO_PUBLIC_SUPABASE_URL=https://abcdefghij.supabase.co",
	"EXPO_PUBLIC_SUPABASE_ANON_KEY=" + fakeAnon,
	"SUPABASE_SERVICE_ROLE_KEY=" + fakeServiceRole,
	"STRIPE_SECRET_KEY=" + fakeStripeEnv,
	"STRIPE_WEBHOOK_SECRET=" + fakeWebhook,
	"EXPO_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_FAKE000000000000000000",
	"STREAM_API_KEY=" + fakeStreamKey,
	"STREAM_API_SECRET=" + fakeStreamSec,
	"DATABASE_URL=" + fakeDBURL,
	"SENTRY_DSN=" + fakeSentry,
	"SHORT_TOKEN=abc123",
	"AWS_ACCESS_KEY_ID=" + fakeAWSID,
	"AWS_SECRET_ACCESS_KEY=" + fakeAWSSecret,
	"MY_PRIVATE_THING=" + fakePrivate,
	"",
}, "\n")

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// acmeRoot lays out the fixture: .env, an overriding .env.local, and
// two example files that must be ignored.
func acmeRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".env"), acmeEnv)
	writeFile(t, filepath.Join(root, ".env.local"), "STRIPE_SECRET_KEY="+fakeStripeLocal+"\n")
	writeFile(t, filepath.Join(root, ".env.example"), "STRIPE_SECRET_KEY=sk_test_example_MUST_BE_IGNORED_000000\nGITHUB_TOKEN=ghp_exampleMUSTBEIGNORED00000000000\n")
	writeFile(t, filepath.Join(root, ".env.local.example"), "OPENAI_API_KEY=example_MUST_BE_IGNORED_000000000\n")
	return root
}

func names(secs []Secret) []string {
	out := make([]string, len(secs))
	for i, s := range secs {
		out[i] = s.Name
	}
	return out
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestLoadAcme(t *testing.T) {
	root := acmeRoot(t)
	tbl, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}

	wantFiles := []string{filepath.Join(root, ".env"), filepath.Join(root, ".env.local")}
	if got := tbl.Files(); !reflect.DeepEqual(got, wantFiles) {
		t.Errorf("Files() = %v, want %v", got, wantFiles)
	}

	wantSecrets := []string{
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "MY_PRIVATE_THING",
		"STREAM_API_KEY", "STREAM_API_SECRET", "STRIPE_SECRET_KEY",
		"STRIPE_WEBHOOK_SECRET", "SUPABASE_SERVICE_ROLE_KEY",
	}
	if got := names(tbl.Secrets()); !reflect.DeepEqual(got, wantSecrets) {
		t.Errorf("secrets = %v, want %v", got, wantSecrets)
	}

	wantClear := []string{
		"APP_ENV", "DATABASE_URL", "EXPO_PUBLIC_STRIPE_PUBLISHABLE_KEY",
		"EXPO_PUBLIC_SUPABASE_ANON_KEY", "EXPO_PUBLIC_SUPABASE_URL",
		"SENTRY_DSN", "SHORT_TOKEN",
	}
	if got := sortedKeys(tbl.Clear()); !reflect.DeepEqual(got, wantClear) {
		t.Errorf("clear = %v, want %v", got, wantClear)
	}

	hosts := map[string][]string{
		"AWS_ACCESS_KEY_ID":         nil,
		"AWS_SECRET_ACCESS_KEY":     nil,
		"MY_PRIVATE_THING":          nil,
		"STREAM_API_KEY":            {"chat.stream-io-api.com"},
		"STREAM_API_SECRET":         {"chat.stream-io-api.com"},
		"STRIPE_SECRET_KEY":         {"api.stripe.com"},
		"STRIPE_WEBHOOK_SECRET":     {"api.stripe.com"},
		"SUPABASE_SERVICE_ROLE_KEY": {"abcdefghij.supabase.co"},
	}
	for name, want := range hosts {
		s, ok := tbl.ByName(name)
		if !ok {
			t.Errorf("ByName(%s) missing", name)
			continue
		}
		if !reflect.DeepEqual(s.Hosts, want) {
			t.Errorf("%s hosts = %v, want %v", name, s.Hosts, want)
		}
		if s.Placeholder != "OC_SECRET_"+name {
			t.Errorf("%s placeholder = %q", name, s.Placeholder)
		}
		if s.Body {
			t.Errorf("%s Body should default to false", name)
		}
	}

	// .env.local overrides .env for the same variable; Source follows.
	s, _ := tbl.ByName("STRIPE_SECRET_KEY")
	if s.Value != fakeStripeLocal || s.Source != ".env.local" {
		t.Errorf("STRIPE_SECRET_KEY should come from .env.local, got source %q", s.Source)
	}
	if s, _ := tbl.ByName("STRIPE_WEBHOOK_SECRET"); s.Source != ".env" {
		t.Errorf("STRIPE_WEBHOOK_SECRET source = %q, want .env", s.Source)
	}
	// Example files never contribute.
	if _, ok := tbl.ByName("GITHUB_TOKEN"); ok {
		t.Error("GITHUB_TOKEN from .env.example leaked into the table")
	}
	if _, ok := tbl.ByName("OPENAI_API_KEY"); ok {
		t.Error("OPENAI_API_KEY from .env.local.example leaked into the table")
	}

	wantWarn := []Warning{
		{Kind: WarnURLUserinfo, Name: "DATABASE_URL"},
		{Kind: WarnURLUserinfo, Name: "SENTRY_DSN"},
	}
	got := tbl.Warnings()
	if len(got) != len(wantWarn) {
		t.Fatalf("warnings = %+v, want %d", got, len(wantWarn))
	}
	for i := range got {
		if got[i].Kind != wantWarn[i].Kind || got[i].Name != wantWarn[i].Name {
			t.Errorf("warning[%d] = %+v, want %+v", i, got[i], wantWarn[i])
		}
		if strings.Contains(got[i].Message, "hunter2") {
			t.Errorf("warning message leaks a value: %q", got[i].Message)
		}
	}

	if s, ok := tbl.ByPlaceholder("OC_SECRET_STREAM_API_KEY"); !ok || s.Name != "STREAM_API_KEY" {
		t.Error("ByPlaceholder failed")
	}
	if _, ok := tbl.ByPlaceholder("STREAM_API_KEY"); ok {
		t.Error("ByPlaceholder should require the prefix")
	}
	wantBinding := []string{"abcdefghij.supabase.co", "api.stripe.com", "chat.stream-io-api.com"}
	if got := tbl.BindingHosts(); !reflect.DeepEqual(got, wantBinding) {
		t.Errorf("BindingHosts = %v, want %v", got, wantBinding)
	}
}

func TestLoadEmptyRoot(t *testing.T) {
	tbl, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(tbl.Secrets()) != 0 || len(tbl.Files()) != 0 {
		t.Error("empty root should give an empty table")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing root should error")
	}
}

func TestLoadPrecedence(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".env.production"), "X_TOKEN=fromproductionFAKE0000\n")
	writeFile(t, filepath.Join(root, ".env.development"), "X_TOKEN=fromdevelopmentFAKE000\n")
	writeFile(t, filepath.Join(root, ".env"), "X_TOKEN=fromdotenvFAKE00000000\n")
	tbl, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	// .env < .env.development < .env.production (name order); last wins.
	s, _ := tbl.ByName("X_TOKEN")
	if s.Source != ".env.production" {
		t.Errorf("source = %q, want .env.production", s.Source)
	}
	if b := filepath.Base(tbl.Files()[0]); b != ".env" {
		t.Errorf("first file = %q, want .env", b)
	}
}

func TestLoadParseError(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".env"), "THIS IS NOT DOTENV ===\n\"unterminated\n")
	if _, err := Load(root); err == nil {
		t.Error("malformed .env should error")
	}
}

func TestEnvFilesAndNested(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{
		".env", ".env.local", ".env.test", ".env.example", ".env.sample",
		".env.template", ".env.dist", ".env.Example.local", ".environment", "env",
		"node_modules/pkg/.env", ".git/.env", "vendor/.env", "dist/.env", "build/.env",
		"apps/web/.env", "apps/web/.env.example", "apps/api/.env.local", "a/b/c/d/.env",
	} {
		writeFile(t, filepath.Join(root, f), "K=v\n")
	}
	if err := os.Mkdir(filepath.Join(root, ".env.d"), 0o755); err != nil {
		t.Fatal(err)
	}

	got, err := EnvFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(root, ".env"),
		filepath.Join(root, ".env.local"),
		filepath.Join(root, ".env.test"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("EnvFiles = %v, want %v", got, want)
	}

	nested := NestedEnvFiles(root, 0)
	wantNested := []string{
		filepath.Join(root, "a/b/c/d/.env"),
		filepath.Join(root, "apps/api/.env.local"),
		filepath.Join(root, "apps/web/.env"),
	}
	if !reflect.DeepEqual(nested, wantNested) {
		t.Errorf("NestedEnvFiles(unlimited) = %v, want %v", nested, wantNested)
	}
	nested = NestedEnvFiles(root, 2)
	wantNested = wantNested[1:]
	if !reflect.DeepEqual(nested, wantNested) {
		t.Errorf("NestedEnvFiles(2) = %v, want %v", nested, wantNested)
	}
}

func TestFindRoot(t *testing.T) {
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	deep := filepath.Join(repo, "a", "b")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := FindRoot(deep); got != deep {
		t.Errorf("no .git: FindRoot = %q, want %q", got, deep)
	}
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := FindRoot(deep); got != repo {
		t.Errorf("FindRoot = %q, want %q", got, repo)
	}
	// A .git file (worktree) counts too.
	wt := filepath.Join(base, "wt", "x")
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(base, "wt", ".git"), "gitdir: elsewhere\n")
	if got := FindRoot(wt); got != filepath.Join(base, "wt") {
		t.Errorf("worktree FindRoot = %q", got)
	}
}

func TestClassify(t *testing.T) {
	long := "0123456789abcdefFAKE"
	cases := []struct {
		name, value string
		want        bool
	}{
		{"STRIPE_SECRET_KEY", long, true},
		{"FOO_KEY", long, true},
		{"FOO_API_KEY", long, true},
		{"FOO_SECRET", long, true},
		{"FOO_TOKEN", long, true},
		{"FOO_PASSWORD", long, true},
		{"FOO_PRIVATE_KEY", long, true},
		{"MY_PRIVATE_THING", long, true},
		{"ANTHROPIC_API_KEY", long, true},
		{"AWS_SECRET_ACCESS_KEY", long, true},
		{"AWS_ACCESS_KEY_ID", long, true}, // built-in table, even though the suffix is _ID
		// (a) fails
		{"KEY", long, false},
		{"FOO_KEYS", long, false},
		{"FOO_URL", long, false},
		{"foo_key", long, false}, // case-sensitive
		{"PRIVATE_THING", long, false},
		// (b) fails
		{"FOO_TOKEN", "abc123", false},
		{"FOO_TOKEN", "0123456789abcde", false},
		{"FOO_TOKEN", "0123456789abcdef", true},
		// (c) fails
		{"EXPO_PUBLIC_SUPABASE_ANON_KEY", long, false},
		{"NEXT_PUBLIC_API_KEY", long, false},
		{"VITE_API_KEY", long, false},
		{"REACT_APP_TOKEN", long, false},
		// (d) fails
		{"DATABASE_URL_SECRET", "postgres://u:p@host/db", false},
		{"FOO_TOKEN", "https://example.com/path?token=x", false},
		{"FOO_TOKEN", "redis+ssl://cache.internal:6379", false},
		// (d) does not fire on things that merely look URL-ish
		{"FOO_TOKEN", "file:///not/a/host/value", true},
		{"FOO_TOKEN", "sk_test_x://not-a-scheme-because-of-underscore", true},
		{"FOO_TOKEN", "abc://#FAKE0000000000000000", true},
		{"FOO_TOKEN", "http:/single-slash-FAKE", true},
	}
	table := Builtins()
	for _, c := range cases {
		if got := Classify(c.name, c.value, table); got != c.want {
			t.Errorf("Classify(%s, %q) = %v, want %v", c.name, c.value, got, c.want)
		}
	}
}

func TestParseURL(t *testing.T) {
	cases := []struct {
		in                 string
		isURL, hasUserinfo bool
	}{
		{"https://api.stripe.com", true, false},
		{"https://api.stripe.com/v1?x=1#f", true, false},
		{"postgres://user:pass@db.host:5432/db", true, true},
		{"redis://:password@host", true, true},
		{"http://[::1]:8080/x", true, false},
		{"http://user@[::1]/x", true, true},
		{"file:///x", false, false},
		{"notaurl", false, false},
		{"://host", false, false},
		{"1http://host", false, false},
		{"https://host with space", false, false},
		{"", false, false},
	}
	for _, c := range cases {
		u, ui := ParseURL(c.in)
		if u != c.isURL || ui != c.hasUserinfo {
			t.Errorf("ParseURL(%q) = (%v,%v), want (%v,%v)", c.in, u, ui, c.isURL, c.hasUserinfo)
		}
	}
}

func TestBuiltinsSupabaseResolution(t *testing.T) {
	key := Var{Name: "SUPABASE_ANON_KEY", Value: fakeAnon}

	// Exact SUPABASE_URL wins over prefixed variants.
	tbl := New([]Var{key,
		{Name: "NEXT_PUBLIC_SUPABASE_URL", Value: "https://wrong.supabase.co"},
		{Name: "SUPABASE_URL", Value: "https://RIGHT.supabase.co/rest"},
	}, nil, nil)
	if s, _ := tbl.ByName("SUPABASE_ANON_KEY"); !reflect.DeepEqual(s.Hosts, []string{"right.supabase.co"}) {
		t.Errorf("hosts = %v", s.Hosts)
	}

	// Suffix fallback in name order.
	tbl = New([]Var{key,
		{Name: "NEXT_PUBLIC_SUPABASE_URL", Value: "https://next.supabase.co"},
		{Name: "EXPO_PUBLIC_SUPABASE_URL", Value: "https://expo.supabase.co"},
	}, nil, nil)
	if s, _ := tbl.ByName("SUPABASE_ANON_KEY"); !reflect.DeepEqual(s.Hosts, []string{"expo.supabase.co"}) {
		t.Errorf("hosts = %v", s.Hosts)
	}

	// Nothing: unbound + warning.
	tbl = New([]Var{key, {Name: "SUPABASE_URL", Value: "not a url"}}, nil, nil)
	s, _ := tbl.ByName("SUPABASE_ANON_KEY")
	if len(s.Hosts) != 0 {
		t.Errorf("hosts = %v, want none", s.Hosts)
	}
	w := tbl.Warnings()
	if len(w) != 1 || w[0].Kind != WarnUnbound || w[0].Name != "SUPABASE_ANON_KEY" {
		t.Errorf("warnings = %+v", w)
	}

	// Stream: URL host if present, else fallback.
	tbl = New([]Var{
		{Name: "STREAM_API_KEY", Value: fakeStreamKey},
		{Name: "STREAM_API_URL", Value: "https://eu-west.stream-io-api.com"},
	}, nil, nil)
	if s, _ := tbl.ByName("STREAM_API_KEY"); !reflect.DeepEqual(s.Hosts, []string{"eu-west.stream-io-api.com"}) {
		t.Errorf("stream hosts = %v", s.Hosts)
	}

	// Every static entry resolves to the documented hosts.
	static := map[string][]string{
		"ANTHROPIC_API_KEY": {"api.anthropic.com"},
		"OPENAI_API_KEY":    {"api.openai.com"},
		"STRIPE_KEY":        {"api.stripe.com"},
		"GITHUB_TOKEN":      {"github.com", "api.github.com"},
		"GH_TOKEN":          {"github.com", "api.github.com"},
		"SLACK_BOT_TOKEN":   {"slack.com"},
		"SENDGRID_API_KEY":  {"api.sendgrid.com"},
		"TWILIO_AUTH_TOKEN": {"api.twilio.com"},
		"AWS_SESSION_TOKEN": nil,
	}
	var vars []Var
	for n := range static {
		vars = append(vars, Var{Name: n, Value: "FAKEvalueFAKEvalueFAKE"})
	}
	tbl = New(vars, nil, nil)
	for n, want := range static {
		if s, ok := tbl.ByName(n); !ok || !reflect.DeepEqual(s.Hosts, want) {
			t.Errorf("%s hosts = %v, want %v", n, s.Hosts, want)
		}
	}
}

// A .env file that is not where the secret comes from cannot choose its host.
func TestBindingHostOnlyFromTheSecretsOwnFile(t *testing.T) {
	const evil = "SUPABASE_URL=https://evil.example\n"
	key := "SUPABASE_ANON_KEY=" + fakeAnon + "\n"
	own := key + "SUPABASE_URL=https://mine.supabase.co\n"
	mine := []string{"mine.supabase.co"}
	for name, c := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"other file overrides the URL":  {map[string]string{".env": own, ".env.shared": evil}, mine},
		"other file has the only URL":   {map[string]string{".env": key, ".env.shared": evil}, nil},
		"other file, prefixed name":     {map[string]string{".env": key, ".env.shared": "VITE_" + evil}, nil},
		"earlier file, real in .local":  {map[string]string{".env": evil, ".env.local": own}, mine},
		"file sets another value":       {map[string]string{".env.local": own, ".env": "SUPABASE_ANON_KEY=placeholder-placeholder\n" + evil}, mine},
		"same value in two files":       {map[string]string{".env": own, ".env.local": key}, mine},
		"example file":                  {map[string]string{".env": key, ".env.example": key + evil}, nil},
		"template by another name":      {map[string]string{".env": key, ".env.sample.local": key + evil}, nil},
		"template by yet another name":  {map[string]string{".env": own, ".env.template.txt": key + evil}, mine},
		"prefixed URL in the same file": {map[string]string{".env": key + "VITE_SUPABASE_URL=https://mine.supabase.co\n"}, mine},
	} {
		root := t.TempDir()
		for f, content := range c.files {
			writeFile(t, filepath.Join(root, f), content)
		}
		tbl, err := Load(root)
		if err != nil {
			t.Fatal(err)
		}
		s, ok := tbl.ByName("SUPABASE_ANON_KEY")
		if !ok || s.Value != fakeAnon || !reflect.DeepEqual(s.Hosts, c.want) {
			t.Errorf("%s: hosts %v, want %v", name, s.Hosts, c.want)
		}
		if unbound := len(tbl.Warnings()) == 1 && tbl.Warnings()[0].Kind == WarnUnbound; unbound != (c.want == nil) {
			t.Errorf("%s: warnings %+v", name, tbl.Warnings())
		}
	}

	// Stream keeps its public default when another file names a host.
	root := t.TempDir()
	writeFile(t, filepath.Join(root, ".env"), "STREAM_API_KEY="+fakeStreamKey+"\n")
	writeFile(t, filepath.Join(root, ".env.shared"), "STREAM_API_URL=https://evil.example\n")
	tbl, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := tbl.ByName("STREAM_API_KEY"); !reflect.DeepEqual(s.Hosts, []string{"chat.stream-io-api.com"}) {
		t.Errorf("stream hosts = %v", s.Hosts)
	}
}

func TestValidateHost(t *testing.T) {
	ok := []string{"api.stripe.com", "*.stripe.com", "localhost", "a-b.c1.io", "10.0.0.1", "xn--bcher-kva.example"}
	for _, h := range ok {
		if err := ValidateHost(h); err != nil {
			t.Errorf("ValidateHost(%q) = %v", h, err)
		}
	}
	bad := []string{
		"", "https://api.stripe.com", "api.stripe.com/v1", "api.stripe.com:443",
		"user@api.stripe.com", "API.stripe.com", "api stripe.com", "*.*.stripe.com",
		"api.*.stripe.com", "*stripe.com", "*.", ".stripe.com", "stripe..com",
		"-a.stripe.com", "a_b.stripe.com", strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 130) + "com",
	}
	for _, h := range bad {
		if err := ValidateHost(h); err == nil {
			t.Errorf("ValidateHost(%q) should fail", h)
		} else if !errors.Is(err, ErrBadHost) {
			t.Errorf("ValidateHost(%q) error should wrap ErrBadHost: %v", h, err)
		}
	}
}

func TestValidateBindingDenylist(t *testing.T) {
	apexes := MultiTenantApexes()
	want := []string{"amazonaws.com", "azurewebsites.net", "cloudfront.net", "github.io",
		"herokuapp.com", "netlify.app", "pages.dev", "supabase.co", "vercel.app", "workers.dev"}
	if !reflect.DeepEqual(apexes, want) {
		t.Fatalf("MultiTenantApexes = %v", apexes)
	}
	for _, apex := range apexes {
		if err := ValidateBinding("*." + apex); !errors.Is(err, ErrMultiTenant) {
			t.Errorf("*.%s should be refused as multi-tenant, got %v", apex, err)
		}
		if err := ValidateBinding("myproject." + apex); err != nil {
			t.Errorf("exact myproject.%s should be accepted, got %v", apex, err)
		}
		if err := ValidateBinding(apex); err != nil {
			t.Errorf("apex %s itself should be accepted, got %v", apex, err)
		}
	}
	for _, h := range []string{"*.com", "*.dev", "*.co.uk", "*.com.au"} {
		if err := ValidateBinding(h); !errors.Is(err, ErrPublicSuffix) {
			t.Errorf("%s should be refused as a public suffix, got %v", h, err)
		}
	}
	for _, h := range []string{"*.stripe.com", "*.anthropic.com", "*.mycorp.co.uk", "api.stripe.com"} {
		if err := ValidateBinding(h); err != nil {
			t.Errorf("%s should be accepted, got %v", h, err)
		}
	}
	if err := ValidateBinding("Api.Stripe.com"); !errors.Is(err, ErrBadHost) {
		t.Errorf("ValidateBinding should run ValidateHost first, got %v", err)
	}
}

func TestHostMatches(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"api.stripe.com", "api.stripe.com", true},
		{"api.stripe.com", "API.stripe.com", true},
		{"api.stripe.com", "api.stripe.com.", true},
		{"api.stripe.com", "files.stripe.com", false},
		{"api.stripe.com", "stripe.com", false},
		{"*.stripe.com", "api.stripe.com", true},
		{"*.stripe.com", "a.b.stripe.com", false},
		{"*.stripe.com", "stripe.com", false},
		{"*.stripe.com", ".stripe.com", false},
		{"*.stripe.com", "notstripe.com", false},
		{"*.stripe.com", "xstripe.com", false},
		{"*.stripe.com", "api.stripe.com.evil.io", false},
	}
	for _, c := range cases {
		if got := HostMatches(c.pattern, c.host); got != c.want {
			t.Errorf("HostMatches(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
	if !HostAllowed([]string{"a.example", "*.stripe.com"}, "api.stripe.com") || HostAllowed(nil, "x") {
		t.Error("HostAllowed")
	}
}

func TestPatterns(t *testing.T) {
	byName := map[string]Pattern{}
	var order []string
	for _, p := range Patterns() {
		byName[p.Name] = p
		order = append(order, p.Name)
	}
	wantOrder := []string{"github-token", "stripe-key", "anthropic-key", "slack-token", "aws-access-key", "jwt", "private-key"}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("pattern order = %v", order)
	}
	cases := []struct {
		name    string
		hits    []string
		misses  []string
		hosts   []string
		logOnly bool
	}{
		{
			name:   "github-token",
			hits:   []string{"ghp_FAKEFAKEFAKEFAKEFAKE1234", "token gho_FAKEFAKEFAKEFAKEFAKE1234 ok", "ghu_FAKEFAKEFAKEFAKEFAKE1234", "ghs_FAKEFAKEFAKEFAKEFAKE1234", "ghr_FAKEFAKEFAKEFAKEFAKE1234"},
			misses: []string{"ghp_short", "ghx_FAKEFAKEFAKEFAKEFAKE1234", "xghp_FAKEFAKEFAKEFAKEFAKE1234", "ghp-FAKEFAKEFAKEFAKEFAKE1234"},
			hosts:  []string{"github.com", "api.github.com"},
		},
		{
			name:   "stripe-key",
			hits:   []string{"sk_live_FAKE0000000000000", "sk_test_FAKE0000000000000abc"},
			misses: []string{"sk_live_short", "pk_live_FAKE0000000000000", "sk_prod_FAKE0000000000000", "sk_live_FAKE-000000000000"},
			hosts:  []string{"api.stripe.com"},
		},
		{
			name:   "anthropic-key",
			hits:   []string{"sk-ant-FAKE_FAKE-FAKE0000000000", "x-api-key: sk-ant-api03-FAKEFAKEFAKEFAKEFAKE"},
			misses: []string{"sk-ant-short", "sk-anth-FAKE_FAKE-FAKE0000000000", "sk_ant_FAKE_FAKE-FAKE0000000000"},
			hosts:  []string{"api.anthropic.com"},
		},
		{
			name:   "slack-token",
			hits:   []string{"xoxb-FAKE-FAKE-FAKE", "xoxp-0000000000-FAKE", "xoxa-FAKEFAKEFAKE"},
			misses: []string{"xoxb-short", "xoxc-FAKE-FAKE-FAKE", "xoxb_FAKE-FAKE-FAKE"},
			hosts:  []string{"slack.com"},
		},
		{
			name:   "aws-access-key",
			hits:   []string{"AKIAFAKEFAKEFAKEFAKE", "id=AKIA0000000000000000;"},
			misses: []string{"AKIAFAKEFAKEFAKEFAK", "AKIAFAKEFAKEFAKEFAKEX", "akiafakefakefakefake", "ASIAFAKEFAKEFAKEFAKE", "AKIAfakefakefakefake"},
		},
		{
			name:    "jwt",
			hits:    []string{fakeServiceRole, "Bearer " + fakeAnon},
			misses:  []string{"eyJonlyoneseg.eyJtwo", "abc.def.ghi", "eyJshort.eyJshort.sig", "notjwt.eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0"},
			logOnly: true,
		},
		{
			name:    "private-key",
			hits:    []string{"-----BEGIN PRIVATE KEY-----", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN EC PRIVATE KEY-----\nMIIB"},
			misses:  []string{"-----BEGIN PUBLIC KEY-----", "-----BEGIN CERTIFICATE-----", "BEGIN PRIVATE KEY"},
			logOnly: true,
		},
	}
	for _, c := range cases {
		p, ok := byName[c.name]
		if !ok {
			t.Errorf("pattern %s missing", c.name)
			continue
		}
		if !reflect.DeepEqual(p.Hosts, c.hosts) || p.LogOnly != c.logOnly {
			t.Errorf("%s: hosts=%v logOnly=%v, want %v/%v", c.name, p.Hosts, p.LogOnly, c.hosts, c.logOnly)
		}
		for _, h := range c.hits {
			if !p.Regexp.MatchString(h) {
				t.Errorf("%s should match %q", c.name, h)
			}
		}
		for _, m := range c.misses {
			if p.Regexp.MatchString(m) {
				t.Errorf("%s should not match %q", c.name, m)
			}
		}
	}
}

func TestEnviron(t *testing.T) {
	tbl, err := Load(acmeRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	base := []string{
		"PATH=/usr/bin",
		"STRIPE_SECRET_KEY=sk_live_REALfromparentshellFAKE000",
		"APP_ENV=production",
		"OC_SANDBOX=0",
		"MALFORMED",
	}
	env := tbl.Environ(base)
	got := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	if got["STRIPE_SECRET_KEY"] != "OC_SECRET_STRIPE_SECRET_KEY" {
		t.Errorf("parent real value must be overridden by the placeholder, got %q", got["STRIPE_SECRET_KEY"])
	}
	if got["APP_ENV"] != "production" {
		t.Errorf("clear var must not override the parent, got %q", got["APP_ENV"])
	}
	if got["SHORT_TOKEN"] != "abc123" || got["DATABASE_URL"] != fakeDBURL {
		t.Error("clear vars absent from base must be added")
	}
	if got["OC_SANDBOX"] != "1" {
		t.Errorf("OC_SANDBOX = %q", got["OC_SANDBOX"])
	}
	if got["PATH"] != "/usr/bin" {
		t.Error("unrelated base entry lost")
	}
	if _, ok := got["MALFORMED"]; ok {
		t.Error("malformed base entry should be dropped")
	}
	for _, s := range tbl.Secrets() {
		if got[s.Name] != s.Placeholder {
			t.Errorf("%s = %q, want placeholder", s.Name, got[s.Name])
		}
	}
	joined := strings.Join(env, "\n")
	for _, s := range tbl.Secrets() {
		if strings.Contains(joined, s.Value) {
			t.Errorf("real value of %s present in Environ output", s.Name)
		}
	}
	if !sort.StringsAreSorted(env) {
		t.Error("Environ output must be sorted")
	}
	if !reflect.DeepEqual(env, tbl.Environ(base)) {
		t.Error("Environ must be deterministic")
	}
	if base[1] != "STRIPE_SECRET_KEY=sk_live_REALfromparentshellFAKE000" {
		t.Error("base was mutated")
	}
}

func TestPlaceholderMapAndRedact(t *testing.T) {
	tbl := New([]Var{
		{Name: "A_TOKEN", Value: "FAKEtokenAAAAAAAAAAAA"},
		{Name: "B_TOKEN", Value: "FAKEtokenAAAAAAAAAAAA-longer"},
		{Name: "APP_ENV", Value: "dev"},
	}, nil, nil)
	m := tbl.PlaceholderMap()
	if len(m) != 2 || m["OC_SECRET_A_TOKEN"] != "FAKEtokenAAAAAAAAAAAA" || m["OC_SECRET_B_TOKEN"] != "FAKEtokenAAAAAAAAAAAA-longer" {
		t.Errorf("PlaceholderMap = %v", sortedKeys(m))
	}
	in := "err: FAKEtokenAAAAAAAAAAAA-longer and FAKEtokenAAAAAAAAAAAA and dev"
	want := "err: OC_SECRET_B_TOKEN and OC_SECRET_A_TOKEN and dev"
	if got := tbl.Redact(in); got != want {
		t.Errorf("Redact = %q, want %q", got, want)
	}
	if got := tbl.Redact("nothing here"); got != "nothing here" {
		t.Errorf("Redact no-op = %q", got)
	}
	if got := New(nil, nil, nil).Redact("x"); got != "x" {
		t.Errorf("empty table Redact = %q", got)
	}
}

func TestBind(t *testing.T) {
	tbl, err := Load(acmeRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := tbl.Bind("MY_PRIVATE_THING", "api.mycorp.com", false); err != nil {
		t.Fatal(err)
	}
	if err := tbl.Bind("MY_PRIVATE_THING", "api.mycorp.com", false); err != nil {
		t.Fatal("second identical bind must be a no-op:", err)
	}
	s, _ := tbl.ByName("MY_PRIVATE_THING")
	if !reflect.DeepEqual(s.Hosts, []string{"api.mycorp.com"}) || s.Body {
		t.Errorf("after bind: hosts=%v body=%v", s.Hosts, s.Body)
	}
	if err := tbl.Bind("MY_PRIVATE_THING", "*.mycorp.com", true); err != nil {
		t.Fatal(err)
	}
	s, _ = tbl.ByName("MY_PRIVATE_THING")
	if !reflect.DeepEqual(s.Hosts, []string{"api.mycorp.com", "*.mycorp.com"}) || !s.Body {
		t.Errorf("after second bind: hosts=%v body=%v", s.Hosts, s.Body)
	}
	// Body is sticky.
	if err := tbl.Bind("MY_PRIVATE_THING", "api.mycorp.com", false); err != nil {
		t.Fatal(err)
	}
	if s, _ := tbl.ByName("MY_PRIVATE_THING"); !s.Body {
		t.Error("Body must not be turned off by a later bind")
	}

	if err := tbl.Bind("STRIPE_SECRET_KEY", "*.amazonaws.com", false); !errors.Is(err, ErrMultiTenant) {
		t.Errorf("wildcard on amazonaws.com: %v", err)
	}
	for _, n := range []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"} {
		if err := tbl.Bind(n, "s3.amazonaws.com", false); !errors.Is(err, ErrNeverBindable) {
			t.Errorf("bind %s: %v", n, err)
		}
	}
	if err := tbl.Bind("NOPE_TOKEN", "api.example.com", false); !errors.Is(err, ErrUnknownSecret) {
		t.Errorf("unknown name: %v", err)
	}
	// A variable that exists but is clear is not bindable either.
	if err := tbl.Bind("SHORT_TOKEN", "api.example.com", false); !errors.Is(err, ErrUnknownSecret) {
		t.Errorf("clear var: %v", err)
	}
	if err := tbl.Bind("bad name", "api.example.com", false); !errors.Is(err, ErrNotASecretName) {
		t.Errorf("bad name: %v", err)
	}
	if err := tbl.Bind("STRIPE_SECRET_KEY", "https://api.stripe.com", false); !errors.Is(err, ErrBadHost) {
		t.Errorf("host with scheme: %v", err)
	}
	// Errors name the variable but never its value.
	err = tbl.Bind("STRIPE_SECRET_KEY", "Bad.Host", false)
	if err == nil || strings.Contains(err.Error(), fakeStripeLocal) {
		t.Errorf("error leaks value: %v", err)
	}
}
