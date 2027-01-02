package policy

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/jaxsonoles/openclose/internal/secrets"
)

func tmpPolicy(t *testing.T) string {
	t.Helper()
	t.Setenv("OC_SANDBOX", "")
	return filepath.Join(t.TempDir(), "config", "openclose", "policy")
}

func TestLoadMissing(t *testing.T) {
	p, err := Load(filepath.Join(t.TempDir(), "nope"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, Policy{}) {
		t.Errorf("missing file should be empty policy, got %+v", p)
	}
}

func TestRoundTrip(t *testing.T) {
	path := tmpPolicy(t)
	if err := AppendBind(path, "MY_TOKEN", "api.mycorp.com", false); err != nil {
		t.Fatal(err)
	}
	if err := AppendBind(path, "MY_TOKEN", "*.mycorp.com", true); err != nil {
		t.Fatal(err)
	}
	if err := AppendAllow(path, "registry.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := AppendAllowRead(path, "/home/x/.config/tool"); err != nil {
		t.Fatal(err)
	}

	// Permissions: dir 0700, file 0600.
	if st, err := os.Stat(filepath.Dir(path)); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("config dir mode = %v, err %v", st.Mode().Perm(), err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("policy file mode = %v, err %v", st.Mode().Perm(), err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	wantRaw := "bind MY_TOKEN api.mycorp.com\nbind MY_TOKEN *.mycorp.com --body\nallow registry.example.com\nallow-read /home/x/.config/tool\n"
	if string(raw) != wantRaw {
		t.Errorf("file =\n%s\nwant\n%s", raw, wantRaw)
	}

	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := Policy{
		Binds: []Bind{
			{Name: "MY_TOKEN", Host: "api.mycorp.com"},
			{Name: "MY_TOKEN", Host: "*.mycorp.com", Body: true},
		},
		Allows:     []string{"registry.example.com"},
		AllowReads: []string{"/home/x/.config/tool"},
	}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("Load = %+v, want %+v", p, want)
	}
}

func TestIdempotentAppend(t *testing.T) {
	path := tmpPolicy(t)
	for i := 0; i < 3; i++ {
		if err := AppendBind(path, "MY_TOKEN", "api.mycorp.com", false); err != nil {
			t.Fatal(err)
		}
		if err := AppendAllow(path, "registry.example.com"); err != nil {
			t.Fatal(err)
		}
		if err := AppendAllowRead(path, "/tmp/x"); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(path)
	if n := strings.Count(string(raw), "\n"); n != 3 {
		t.Errorf("expected 3 lines after repeated appends, got %d:\n%s", n, raw)
	}
	// Same bind with --body is a different line and is appended.
	if err := AppendBind(path, "MY_TOKEN", "api.mycorp.com", true); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Binds) != 2 || !p.Binds[1].Body {
		t.Errorf("binds = %+v", p.Binds)
	}
}

func TestAppendToFileWithoutTrailingNewline(t *testing.T) {
	path := tmpPolicy(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# hand edited\nallow a.example"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AppendAllow(path, "b.example"); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Allows, []string{"a.example", "b.example"}) {
		t.Errorf("allows = %v", p.Allows)
	}
}

func TestMalformed(t *testing.T) {
	cases := []struct {
		content string
		line    int
	}{
		{"allow a.example\nbind\n", 2},
		{"bind X\n", 1},
		{"\n# c\nbind X host extra flags\n", 3},
		{"bind X host --nope\n", 1},
		{"bind X *.amazonaws.com\n", 1},
		{"bind AWS_SECRET_ACCESS_KEY s3.amazonaws.com\n", 1},
		{"bind 1BAD host\n", 1},
		{"allow https://a.example\n", 1},
		{"allow a.example b.example\n", 1},
		{"allow-http http://a.example\n", 1},
		{"allow-http *.com\n", 1},
		{"allow-http a.example b.example\n", 1},
		{"allow-read relative/path\n", 1},
		{"allow-read /a/../b\n", 1},
		{"frobnicate x\n", 1},
		{"allow a.example\n\n\nallowread /x\n", 4},
	}
	for _, c := range cases {
		_, err := Parse(strings.NewReader(c.content))
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%q: want ErrMalformed, got %v", c.content, err)
			continue
		}
		if !strings.Contains(err.Error(), "line "+strconv.Itoa(c.line)+":") {
			t.Errorf("%q: want line %d in %q", c.content, c.line, err)
		}
	}
	// A malformed existing file blocks appends rather than being extended.
	path := tmpPolicy(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("garbage\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AppendAllow(path, "a.example"); !errors.Is(err, ErrMalformed) {
		t.Errorf("append to malformed file: %v", err)
	}
}

func TestAllowHTTP(t *testing.T) {
	path := tmpPolicy(t)
	for range 2 { // the second append is a no-op
		if err := AppendAllowHTTP(path, "legacy.example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if raw, err := os.ReadFile(path); err != nil || string(raw) != "allow-http legacy.example.com\n" {
		t.Errorf("file = %q, %v", raw, err)
	}
	if p, err := Load(path); err != nil || !reflect.DeepEqual(p, Policy{AllowHTTP: []string{"legacy.example.com"}}) {
		t.Errorf("Load = %+v, %v", p, err)
	}
	t.Setenv("OC_SANDBOX", "1")
	if err := AppendAllowHTTP(path, "other.example.com"); !errors.Is(err, ErrInSandbox) {
		t.Errorf("inside a session: %v", err)
	}
}

func TestRefusedInSandbox(t *testing.T) {
	path := tmpPolicy(t)
	t.Setenv("OC_SANDBOX", "1")
	if err := AppendBind(path, "MY_TOKEN", "api.mycorp.com", false); !errors.Is(err, ErrInSandbox) {
		t.Errorf("AppendBind: %v", err)
	}
	if err := AppendAllow(path, "a.example"); !errors.Is(err, ErrInSandbox) {
		t.Errorf("AppendAllow: %v", err)
	}
	if err := AppendAllowRead(path, "/x"); !errors.Is(err, ErrInSandbox) {
		t.Errorf("AppendAllowRead: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("nothing may be written under OC_SANDBOX=1")
	}
	// Reading is still fine inside the sandbox (the file is deny-read
	// there anyway; that is the adapter's job).
	if _, err := Load(path); err != nil {
		t.Errorf("Load in sandbox: %v", err)
	}
}

func TestRefusedBinds(t *testing.T) {
	path := tmpPolicy(t)
	if err := AppendBind(path, "X", "*.amazonaws.com", false); !errors.Is(err, secrets.ErrMultiTenant) {
		t.Errorf("*.amazonaws.com: %v", err)
	}
	for _, apex := range secrets.MultiTenantApexes() {
		if err := AppendBind(path, "X", "*."+apex, false); !errors.Is(err, secrets.ErrMultiTenant) {
			t.Errorf("*.%s: %v", apex, err)
		}
	}
	if err := AppendBind(path, "AWS_SECRET_ACCESS_KEY", "s3.amazonaws.com", false); !errors.Is(err, secrets.ErrNeverBindable) {
		t.Errorf("AWS_SECRET_ACCESS_KEY: %v", err)
	}
	if err := AppendBind(path, "AWS_ACCESS_KEY_ID", "s3.amazonaws.com", false); !errors.Is(err, secrets.ErrNeverBindable) {
		t.Errorf("AWS_ACCESS_KEY_ID: %v", err)
	}
	if err := AppendBind(path, "X", "*.com", false); !errors.Is(err, secrets.ErrPublicSuffix) {
		t.Errorf("*.com: %v", err)
	}
	if err := AppendBind(path, "X", "Api.Example.com", false); !errors.Is(err, secrets.ErrBadHost) {
		t.Errorf("upper-case host: %v", err)
	}
	if err := AppendBind(path, "not a name", "api.example.com", false); err == nil {
		t.Error("bad name accepted")
	}
	if err := AppendAllow(path, "a.example/path"); !errors.Is(err, secrets.ErrBadHost) {
		t.Errorf("allow with path: %v", err)
	}
	if err := AppendAllowRead(path, "relative"); err == nil {
		t.Error("relative allow-read accepted")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("refused appends must not create the file")
	}
	// Exact hosts on multi-tenant apexes are fine.
	if err := AppendBind(path, "X", "myproject.supabase.co", false); err != nil {
		t.Errorf("exact supabase host: %v", err)
	}
}
