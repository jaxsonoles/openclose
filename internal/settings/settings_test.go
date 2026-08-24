package settings

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jaxsonoles/openclose/internal/adapter"
)

func TestHashFilesAbsentVsPresent(t *testing.T) {
	dir := t.TempDir()
	present := filepath.Join(dir, "settings.json")
	empty := filepath.Join(dir, "empty.json")
	absent := filepath.Join(dir, "missing.json")
	os.WriteFile(present, []byte(`{"a":1}`), 0o600)
	os.WriteFile(empty, nil, 0o600)

	h, err := HashFiles([]string{present, empty, absent})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(`{"a":1}`))
	if h[present] != hex.EncodeToString(sum[:]) {
		t.Errorf("present hash = %s", h[present])
	}
	if h[absent] != Absent {
		t.Errorf("absent hash = %q, want %q", h[absent], Absent)
	}
	if h[empty] == Absent || h[empty] == h[present] {
		t.Errorf("empty file must hash as present: %s", h[empty])
	}
	// A directory is an error, not "absent".
	if _, err := HashFiles([]string{dir}); err == nil {
		t.Error("expected error hashing a directory")
	}
}

func TestDrift(t *testing.T) {
	prev := Record{CLI: "x", Hashes: Hashes{"/a": "1", "/b": Absent}}
	if got := Drift(Record{}, Hashes{"/a": "1"}); got != nil {
		t.Errorf("zero record must not drift: %v", got)
	}
	if got := Drift(prev, Hashes{"/a": "1", "/b": Absent}); len(got) != 0 {
		t.Errorf("equal must not drift: %v", got)
	}
	got := Drift(prev, Hashes{"/a": "2", "/b": "3", "/c": "4"})
	if len(got) != 3 {
		t.Fatalf("changes = %v", got)
	}
	if got[0] != (Change{Path: "/a", Was: "1", Now: "2"}) ||
		got[1] != (Change{Path: "/b", Was: Absent, Now: "3"}) ||
		got[2] != (Change{Path: "/c", Was: Absent, Now: "4"}) {
		t.Errorf("changes = %+v", got)
	}
	// Removed file shows as -> absent.
	got = Drift(prev, Hashes{"/b": Absent})
	if len(got) != 1 || got[0].Now != Absent {
		t.Errorf("removed = %+v", got)
	}
}

func TestCheckRefusesUntilAcknowledged(t *testing.T) {
	state := t.TempDir()
	t.Setenv("OPENCLOSE_STATE_DIR", state)
	cli := &adapter.CLI{Name: "t", InformationalSettings: []string{"/home/u/.claude.json"}}

	// No record yet: nothing to compare.
	ch, err := Check(cli, Hashes{"/a": "1"})
	if err != nil || len(ch) != 0 {
		t.Fatalf("first run: %v %v", ch, err)
	}
	if err := RecordEnd("t", "01SESSION", Hashes{"/a": "1", "/home/u/.claude.json": "x"}); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(state, "settings-hashes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("hashes file mode = %o", st.Mode().Perm())
	}

	// Same hashes: fine. Only the informational file changed: fine.
	ch, _ = Check(cli, Hashes{"/a": "1", "/home/u/.claude.json": "x"})
	if Refuses(ch) {
		t.Errorf("unchanged refused: %v", ch)
	}
	ch, _ = Check(cli, Hashes{"/a": "1", "/home/u/.claude.json": "y"})
	if len(ch) != 1 || !ch[0].Informational || Refuses(ch) {
		t.Errorf("informational change must not refuse: %+v", ch)
	}

	// Real drift refuses.
	ch, _ = Check(cli, Hashes{"/a": "2", "/home/u/.claude.json": "y"})
	if !Refuses(ch) || len(Refusing(ch)) != 1 || Refusing(ch)[0].Path != "/a" {
		t.Errorf("drift not refused: %+v", ch)
	}
	banner := Banner(ch)
	if !strings.Contains(banner, "/a") || !strings.Contains(banner, "ack-drift") || !strings.Contains(banner, "informational") {
		t.Errorf("banner = %q", banner)
	}

	// Acknowledge: the current state is the new baseline.
	if err := Acknowledge("t", Hashes{"/a": "2", "/home/u/.claude.json": "y"}); err != nil {
		t.Fatal(err)
	}
	ch, _ = Check(cli, Hashes{"/a": "2", "/home/u/.claude.json": "y"})
	if Refuses(ch) {
		t.Errorf("acknowledged state refused: %v", ch)
	}
	// Even a further change is not refused while the record is acknowledged
	// (the next RecordEnd writes a fresh unacknowledged baseline).
	ch, _ = Check(cli, Hashes{"/a": "3"})
	if Refuses(ch) {
		t.Errorf("acknowledged record must not refuse: %v", ch)
	}
	if err := RecordEnd("t", "02SESSION", Hashes{"/a": "3"}); err != nil {
		t.Fatal(err)
	}
	ch, _ = Check(cli, Hashes{"/a": "4"})
	if !Refuses(ch) {
		t.Error("fresh record must refuse drift again")
	}

	// Records are per CLI.
	rec, err := LoadRecorded(filepath.Join(state, "settings-hashes.json"), "other")
	if err != nil || !rec.IsZero() {
		t.Errorf("other cli record = %+v %v", rec, err)
	}
	rec, _ = LoadRecorded(filepath.Join(state, "settings-hashes.json"), "t")
	if rec.Session != "02SESSION" || rec.Acknowledged {
		t.Errorf("record = %+v", rec)
	}
}

func TestGenerate(t *testing.T) {
	cli := &adapter.CLI{
		Name: "t",
		RenderSettings: func(cfg adapter.SessionConfig) ([]byte, error) {
			return []byte(`{"proxy":"` + cfg.ProxyAddr + `"}`), nil
		},
	}
	path, cleanup, err := Generate(cli, adapter.SessionConfig{ProxyAddr: "127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("settings file mode = %o", st.Mode().Perm())
	}
	dst, _ := os.Stat(filepath.Dir(path))
	if dst.Mode().Perm() != 0o700 {
		t.Errorf("settings dir mode = %o", dst.Mode().Perm())
	}
	if !strings.HasPrefix(filepath.Base(filepath.Dir(path)), "openclose-session-") {
		t.Errorf("dir name = %s", filepath.Dir(path))
	}
	b, _ := os.ReadFile(path)
	if string(b) != `{"proxy":"127.0.0.1:1"}` {
		t.Errorf("content = %s", b)
	}
	cleanup()
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Error("cleanup did not remove the session dir")
	}

	if _, _, err := Generate(&adapter.CLI{Name: "none"}, adapter.SessionConfig{}); err == nil {
		t.Error("expected error for adapter without RenderSettings")
	}
}
