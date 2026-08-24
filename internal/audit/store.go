package audit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// genesisHash is the PrevHash of the first row in a fresh log.
const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

const schema = `
CREATE TABLE IF NOT EXISTS events (
	id           INTEGER PRIMARY KEY,
	time         TEXT    NOT NULL,
	session      TEXT    NOT NULL,
	host         TEXT    NOT NULL,
	method       TEXT    NOT NULL,
	path         TEXT    NOT NULL,
	outcome      TEXT    NOT NULL,
	reason       TEXT    NOT NULL,
	placeholders TEXT    NOT NULL,
	substituted  TEXT    NOT NULL,
	req_bytes    INTEGER NOT NULL,
	resp_bytes   INTEGER NOT NULL,
	status       INTEGER NOT NULL,
	client       TEXT    NOT NULL,
	prev_hash    TEXT    NOT NULL,
	hash         TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS events_session_time ON events(session, time);
CREATE INDEX IF NOT EXISTS events_outcome ON events(outcome);
`

// Store is an open audit log. Appends are serialised so the hash chain
// never forks; reads may run concurrently with appends (WAL).
type Store struct {
	db *sql.DB

	mu       sync.Mutex // guards the chain head below and serialises Append
	lastID   int64
	lastHash string
	closed   bool
}

// Filter selects rows for Query. Zero values mean "no constraint".
type Filter struct {
	Session  string
	Refused  bool // shorthand for Outcomes = [Refused]
	Outcomes []Outcome
	Since    time.Time
	Limit    int // 0: unlimited
}

// Open opens (creating if needed) the audit log at path. The parent
// directory is created 0700 and the file is 0600.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("audit: create dir: %w", err)
	}
	// Create the file ourselves so its mode is 0600 regardless of umask.
	// SQLite mirrors the main file's mode onto -wal and -shm.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open: %w", err)
	}
	_ = f.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("audit: chmod: %w", err)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("audit: open db: %w", err)
	}
	// One connection: pragmas apply to it and the WAL writer is unique.
	db.SetMaxOpenConns(1)
	for _, p := range []string{
		"PRAGMA busy_timeout = 5000",
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = NORMAL",
	} {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("audit: %s: %w", p, err)
		}
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("audit: schema: %w", err)
	}

	s := &Store{db: db, lastHash: genesisHash}
	row := db.QueryRow("SELECT id, hash FROM events ORDER BY id DESC LIMIT 1")
	switch err := row.Scan(&s.lastID, &s.lastHash); {
	case errors.Is(err, sql.ErrNoRows):
		s.lastID, s.lastHash = 0, genesisHash
	case err != nil:
		_ = db.Close()
		return nil, fmt.Errorf("audit: read chain head: %w", err)
	}
	return s, nil
}

// Close closes the store. Further Appends fail.
func (s *Store) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	return s.db.Close()
}

// NewSessionID returns a fresh ULID for an openclose run.
func NewSessionID() string {
	return ulid.MustNew(ulid.Timestamp(time.Now()), rand.Reader).String()
}

// Append writes one row to the log. It fills Time if zero, sets PrevHash and
// Hash, and on success sets row.ID. Errors (disk full, closed store) are
// returned to the caller; the proxy is expected to forward the request
// anyway and warn.
func (s *Store) Append(ctx context.Context, row *Row) error {
	if row == nil {
		return errors.New("audit: nil row")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("audit: store is closed")
	}
	if row.Time.IsZero() {
		row.Time = time.Now()
	}
	row.Time = row.Time.UTC()
	if row.Placeholders == nil {
		row.Placeholders = []string{}
	}
	if row.Substituted == nil {
		row.Substituted = []string{}
	}
	row.ID = s.lastID + 1
	row.PrevHash = s.lastHash
	row.Hash = hashRow(row)

	ph, _ := json.Marshal(row.Placeholders)
	sub, _ := json.Marshal(row.Substituted)
	_, err := s.db.ExecContext(ctx, `INSERT INTO events
		(id, time, session, host, method, path, outcome, reason, placeholders,
		 substituted, req_bytes, resp_bytes, status, client, prev_hash, hash)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		row.ID, row.Time.Format(time.RFC3339Nano), row.Session, row.Host, row.Method,
		row.Path, string(row.Outcome), row.Reason, string(ph), string(sub),
		row.ReqBytes, row.RespBytes, row.Status, row.Client, row.PrevHash, row.Hash)
	if err != nil {
		row.ID, row.PrevHash, row.Hash = 0, "", ""
		return fmt.Errorf("audit: append: %w", err)
	}
	s.lastID, s.lastHash = row.ID, row.Hash
	return nil
}

// Query returns rows matching f, newest first.
func (s *Store) Query(ctx context.Context, f Filter) ([]Row, error) {
	var where []string
	var args []any
	if f.Session != "" {
		where = append(where, "session = ?")
		args = append(args, f.Session)
	}
	outcomes := append([]Outcome(nil), f.Outcomes...)
	if f.Refused {
		outcomes = append(outcomes, Refused)
	}
	if len(outcomes) > 0 {
		marks := make([]string, len(outcomes))
		for i, o := range outcomes {
			marks[i] = "?"
			args = append(args, string(o))
		}
		where = append(where, "outcome IN ("+strings.Join(marks, ",")+")")
	}
	if !f.Since.IsZero() {
		where = append(where, "time >= ?")
		args = append(args, f.Since.UTC().Format(time.RFC3339Nano))
	}
	q := "SELECT " + columns + " FROM events"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC"
	if f.Limit > 0 {
		q += " LIMIT ?"
		args = append(args, f.Limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("audit: query: %w", err)
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Verify walks the whole chain oldest-first and returns the number of rows
// checked. The error names the first row whose hash or link is broken.
func (s *Store) Verify(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+columns+" FROM events ORDER BY id ASC")
	if err != nil {
		return 0, fmt.Errorf("audit: verify: %w", err)
	}
	defer rows.Close()
	n := 0
	prevID, prevHash := int64(0), genesisHash
	for rows.Next() {
		r, err := scanRow(rows)
		if err != nil {
			return n, err
		}
		if r.ID != prevID+1 {
			return n, fmt.Errorf("audit: row %d: expected id %d (gap or reorder)", r.ID, prevID+1)
		}
		if r.PrevHash != prevHash {
			return n, fmt.Errorf("audit: row %d: prev_hash does not match row %d", r.ID, prevID)
		}
		if got := hashRow(&r); got != r.Hash {
			return n, fmt.Errorf("audit: row %d: hash mismatch (row modified)", r.ID)
		}
		prevID, prevHash = r.ID, r.Hash
		n++
	}
	return n, rows.Err()
}

const columns = "id, time, session, host, method, path, outcome, reason, placeholders, " +
	"substituted, req_bytes, resp_bytes, status, client, prev_hash, hash"

func scanRow(rows *sql.Rows) (Row, error) {
	var r Row
	var ts, outcome, ph, sub string
	if err := rows.Scan(&r.ID, &ts, &r.Session, &r.Host, &r.Method, &r.Path, &outcome,
		&r.Reason, &ph, &sub, &r.ReqBytes, &r.RespBytes, &r.Status, &r.Client,
		&r.PrevHash, &r.Hash); err != nil {
		return r, fmt.Errorf("audit: scan: %w", err)
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return r, fmt.Errorf("audit: row %d: bad time %q", r.ID, ts)
	}
	r.Time = t
	r.Outcome = Outcome(outcome)
	if err := json.Unmarshal([]byte(ph), &r.Placeholders); err != nil {
		return r, fmt.Errorf("audit: row %d: bad placeholders", r.ID)
	}
	if err := json.Unmarshal([]byte(sub), &r.Substituted); err != nil {
		return r, fmt.Errorf("audit: row %d: bad substituted", r.ID)
	}
	return r, nil
}

// canonical is the hashed view of a Row: every field except Hash, in a
// fixed order, with Time rendered exactly as it is stored.
type canonical struct {
	ID           int64    `json:"id"`
	Time         string   `json:"time"`
	Session      string   `json:"session"`
	Host         string   `json:"host"`
	Method       string   `json:"method"`
	Path         string   `json:"path"`
	Outcome      Outcome  `json:"outcome"`
	Reason       string   `json:"reason"`
	Placeholders []string `json:"placeholders"`
	Substituted  []string `json:"substituted"`
	ReqBytes     int64    `json:"req_bytes"`
	RespBytes    int64    `json:"resp_bytes"`
	Status       int      `json:"status"`
	Client       string   `json:"client"`
	PrevHash     string   `json:"prev_hash"`
}

func hashRow(r *Row) string {
	c := canonical{
		ID: r.ID, Time: r.Time.UTC().Format(time.RFC3339Nano), Session: r.Session,
		Host: r.Host, Method: r.Method, Path: r.Path, Outcome: r.Outcome,
		Reason: r.Reason, Placeholders: r.Placeholders, Substituted: r.Substituted,
		ReqBytes: r.ReqBytes, RespBytes: r.RespBytes, Status: r.Status,
		Client: r.Client, PrevHash: r.PrevHash,
	}
	if c.Placeholders == nil {
		c.Placeholders = []string{}
	}
	if c.Substituted == nil {
		c.Substituted = []string{}
	}
	b, _ := json.Marshal(c) // struct fields marshal in declaration order
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
