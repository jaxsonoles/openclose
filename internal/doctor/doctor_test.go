package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	cases := map[string][3]int{
		"bubblewrap 0.11.1":     {0, 11, 1},
		"2.1.241 (Claude Code)": {2, 1, 241},
	}
	for in, want := range cases {
		got, ok := ParseVersion(in)
		if !ok || got != want {
			t.Errorf("ParseVersion(%q) = %v,%v want %v", in, got, ok, want)
		}
	}
	if _, ok := ParseVersion("nope"); ok {
		t.Error("expected failure")
	}
}

func TestAtLeast(t *testing.T) {
	if !atLeast([3]int{0, 11, 1}, MinBwrap) {
		t.Error("0.11.1 should satisfy 0.9.0")
	}
	if atLeast([3]int{0, 8, 9}, MinBwrap) {
		t.Error("0.8.9 should not satisfy 0.9.0")
	}
	if !atLeast(MinBwrap, MinBwrap) {
		t.Error("equal should satisfy")
	}
}

func TestRepoChecks(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(root, ".env"), []byte(
		"STRIPE_SECRET_KEY=sk_test_51ABCDEFGHIJKLMNOPQRSTUVWXYZ\nDATABASE_URL=postgres://u:p@h/db\n"), 0o600))
	must(os.MkdirAll(filepath.Join(root, "packages", "api"), 0o755))
	must(os.WriteFile(filepath.Join(root, "packages", "api", ".env"), []byte("X_TOKEN=abcdefghijklmnopqrstuvwxyz\n"), 0o600))

	r := Repo(context.Background(), root)
	byName := map[string]Check{}
	for _, c := range r.Checks {
		byName[c.Name] = c
	}
	if c := byName["nested .env files"]; c.OK || !strings.Contains(c.Detail, "packages/api/.env") {
		t.Errorf("nested check: %+v", c)
	}
	if c := byName["secret classification"]; c.OK || !strings.Contains(c.Detail, "url-userinfo") {
		t.Errorf("classification warning expected: %+v", c)
	}
	if c := byName[".env not tracked by git"]; !c.OK {
		t.Errorf("no git repo should be fine: %+v", c)
	}
	if r.Fatal() {
		t.Error("nothing here is fatal")
	}
	out := Format(r)
	if strings.Contains(out, "sk_test_51") {
		t.Fatal("doctor output leaked a secret value")
	}
}

func TestEnvironmentDoesNotPanic(t *testing.T) {
	t.Setenv("OPENCLOSE_STATE_DIR", t.TempDir())
	t.Setenv("OPENCLOSE_CONFIG_DIR", t.TempDir())
	r := Environment(context.Background())
	if len(r.Checks) < 5 {
		t.Fatalf("expected checks, got %d", len(r.Checks))
	}
	_ = Format(r)
}
