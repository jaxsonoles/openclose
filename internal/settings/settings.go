// Package settings generates the per-session settings file for the agent
// CLI (via the adapter), hashes the CLI's persistent settings files at
// session start and end, and detects drift between sessions.
//
// Drift means "the CLI's persistent settings changed between the end
// hash openclose last recorded and now". Within a session, start ≠ end is
// shown as a red banner and recorded, so the next `run` refuses until
// `doctor --ack-drift` acknowledges it. A settings edit is how an agent
// would turn its own sandbox off, which is why it is never silent.
package settings

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jaxsonoles/openclose/internal/adapter"
	"github.com/jaxsonoles/openclose/internal/paths"
)

// Absent is the hash recorded for a settings file that does not exist,
// so that "file created" and "file removed" are both visible as drift.
const Absent = "absent"

// Generate renders cli's session settings for cfg into a 0600 file inside
// a fresh 0700 directory under os.TempDir(). cleanup removes both. The
// caller appends path to cfg.DenyWrite so the sandbox cannot edit it.
func Generate(cli *adapter.CLI, cfg adapter.SessionConfig) (path string, cleanup func(), err error) {
	if cli.RenderSettings == nil {
		return "", nil, fmt.Errorf("settings: adapter %s cannot render settings", cli.Name)
	}
	body, err := cli.RenderSettings(cfg)
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", "openclose-session-*")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	if err := os.Chmod(dir, 0o700); err != nil {
		cleanup()
		return "", nil, err
	}
	path = filepath.Join(dir, "settings.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

// Hashes maps a settings file path to the hex SHA-256 of its contents,
// or Absent when it does not exist.
type Hashes map[string]string

// HashFiles hashes every path. A missing file records Absent; any other
// read error (permission, directory) is returned.
func HashFiles(files []string) (Hashes, error) {
	h := make(Hashes, len(files))
	for _, p := range files {
		sum, err := hashFile(p)
		if err != nil {
			return nil, err
		}
		h[p] = sum
	}
	return h, nil
}

func hashFile(p string) (string, error) {
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return Absent, nil
	}
	if err != nil {
		return "", fmt.Errorf("settings: hash %s: %w", p, err)
	}
	defer f.Close()
	d := sha256.New()
	if _, err := io.Copy(d, f); err != nil {
		return "", fmt.Errorf("settings: hash %s: %w", p, err)
	}
	return hex.EncodeToString(d.Sum(nil)), nil
}

// Record is the end-of-session state of one CLI's settings files.
type Record struct {
	// CLI is the adapter name the record is for.
	CLI string `json:"cli"`
	// Session is the ULID of the session that produced the hashes.
	Session string `json:"session"`
	// EndedAt is when the hashes were taken.
	EndedAt time.Time `json:"endedAt"`
	// Hashes are the file hashes at that time.
	Hashes Hashes `json:"hashes"`
	// Acknowledged is set by `doctor --ack-drift`: the user has seen the
	// current state and `run` may proceed from it.
	Acknowledged bool `json:"acknowledged"`
}

// IsZero reports whether the record was never written.
func (r Record) IsZero() bool { return r.CLI == "" && len(r.Hashes) == 0 }

// Change is one settings file whose hash differs.
type Change struct {
	Path string
	Was  string
	Now  string
	// Informational marks a file the CLI rewrites itself
	// (adapter.CLI.InformationalSettings): shown, never refused on.
	Informational bool
}

func (c Change) String() string {
	s := fmt.Sprintf("%s: %s -> %s", c.Path, short(c.Was), short(c.Now))
	if c.Informational {
		s += " (informational: the CLI rewrites this file itself)"
	}
	return s
}

// Refusing returns the changes that block a run: every non-informational one.
func Refusing(changes []Change) []Change {
	var out []Change
	for _, c := range changes {
		if !c.Informational {
			out = append(out, c)
		}
	}
	return out
}

// Refuses reports whether any change blocks a run.
func Refuses(changes []Change) bool { return len(Refusing(changes)) > 0 }

func short(h string) string {
	if h == Absent || len(h) <= 12 {
		return h
	}
	return h[:12]
}

// store is the on-disk file: one record per CLI name.
type store map[string]Record

func loadStore(path string) (store, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return store{}, nil
	}
	if err != nil {
		return nil, err
	}
	var s store
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("settings: %s: %w", path, err)
	}
	if s == nil {
		s = store{}
	}
	return s, nil
}

func saveStore(path string, s store) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadRecorded returns the record for cli from the hashes file at path.
// A missing file or CLI yields a zero Record and no error.
func LoadRecorded(path, cli string) (Record, error) {
	s, err := loadStore(path)
	if err != nil {
		return Record{}, err
	}
	return s[cli], nil
}

// SaveRecorded writes rec into the hashes file at path under rec.CLI,
// keeping the other CLIs' records. The file is 0600.
func SaveRecorded(path string, rec Record) error {
	if rec.CLI == "" {
		return errors.New("settings: record has no CLI name")
	}
	s, err := loadStore(path)
	if err != nil {
		return err
	}
	s[rec.CLI] = rec
	return saveStore(path, s)
}

// Drift lists the files whose hash in now differs from prev. It is empty
// when prev is zero (nothing to compare against) or when equal. A path
// present on only one side is reported with Absent on the other.
func Drift(prev Record, now Hashes) []Change {
	if prev.IsZero() {
		return nil
	}
	keys := map[string]bool{}
	for p := range prev.Hashes {
		keys[p] = true
	}
	for p := range now {
		keys[p] = true
	}
	var out []Change
	for p := range keys {
		was, ok := prev.Hashes[p]
		if !ok {
			was = Absent
		}
		cur, ok := now[p]
		if !ok {
			cur = Absent
		}
		if was != cur {
			out = append(out, Change{Path: p, Was: was, Now: cur})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Check compares now with the recorded end hashes for cli in
// paths.SettingsHashes(). Changes are returned only when the record is
// not acknowledged: after `doctor --ack-drift` the recorded state is the
// new baseline and run proceeds. Changes to cli.InformationalSettings
// are flagged Informational; use Refuses to decide whether to start.
func Check(cli *adapter.CLI, now Hashes) ([]Change, error) {
	rec, err := LoadRecorded(paths.SettingsHashes(), cli.Name)
	if err != nil {
		return nil, err
	}
	if rec.Acknowledged {
		return nil, nil
	}
	return MarkInformational(cli, Drift(rec, now)), nil
}

// MarkInformational sets Informational on every change to one of cli's
// InformationalSettings files and returns the slice.
func MarkInformational(cli *adapter.CLI, changes []Change) []Change {
	for i := range changes {
		changes[i].Informational = cli.IsInformational(changes[i].Path)
	}
	return changes
}

// Acknowledge records now as the acknowledged baseline for cli
// (`doctor --ack-drift`).
func Acknowledge(cli string, now Hashes) error {
	return SaveRecorded(paths.SettingsHashes(), Record{
		CLI:          cli,
		EndedAt:      time.Now(),
		Hashes:       now,
		Acknowledged: true,
	})
}

// RecordEnd writes a fresh, unacknowledged record of the end-of-session
// hashes for cli. The next run compares against it.
func RecordEnd(cli, session string, hashes Hashes) error {
	return SaveRecorded(paths.SettingsHashes(), Record{
		CLI:     cli,
		Session: session,
		EndedAt: time.Now(),
		Hashes:  hashes,
	})
}

// Banner renders the drift banner for the terminal: red when a change
// blocks the next run, plain when every change is informational. Empty
// when there are no changes.
func Banner(changes []Change) string {
	if len(changes) == 0 {
		return ""
	}
	const red, bold, reset = "\x1b[31m", "\x1b[1m", "\x1b[0m"
	var b strings.Builder
	if !Refuses(changes) {
		b.WriteString("openclose: agent CLI state files changed during this session (informational)\n")
		for _, c := range changes {
			fmt.Fprintf(&b, "   %s\n", c.String())
		}
		return b.String()
	}
	fmt.Fprintf(&b, "%s%s!! openclose: agent CLI settings changed during this session%s\n", red, bold, reset)
	for _, c := range changes {
		fmt.Fprintf(&b, "%s   %s%s\n", red, c.String(), reset)
	}
	fmt.Fprintf(&b, "%s   Review the files above. The next `openclose run` refuses until `openclose doctor --ack-drift`.%s\n", red, reset)
	return b.String()
}
