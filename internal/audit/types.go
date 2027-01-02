// Package audit is the append-only SQLite audit log.
//
// One row per proxied request (or per TLS handshake failure). Bodies are
// never stored. Each row carries the hash of the previous row so tampering
// is detectable by the author (external anchoring is a TODO).
package audit

import (
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Outcome is what the proxy did with a request.
type Outcome string

const (
	// Allowed: forwarded unchanged (no placeholder, no real value seen).
	Allowed Outcome = "allowed"
	// Substituted: at least one placeholder was replaced by its real value
	// toward a bound host.
	Substituted Outcome = "substituted"
	// Scrubbed: a real value toward a CLI host was replaced by its placeholder.
	Scrubbed Outcome = "scrubbed"
	// Refused: 403 — real value or placeholder toward a host outside the
	// binding, loopback/private CONNECT, unsupported encoding, and so on.
	Refused Outcome = "refused"
	// TLSFailed: a client inside the sandbox rejected the openclose CA.
	TLSFailed Outcome = "tls-failed"
)

// Printable returns s with every non-printable character escaped. Paths
// come from the agent: printed raw, a newline or escape sequence in one
// could forge or hide lines when the log is shown in a terminal.
func Printable(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
		return s
	}
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}

// Row is one audit record.
type Row struct {
	ID           int64
	Time         time.Time
	Session      string // ULID of the openclose run
	Host         string
	Method       string
	Path         string // path only, never query values
	Outcome      Outcome
	Reason       string   // short machine-readable reason for Refused / TLSFailed
	Placeholders []string // placeholder names seen in the request
	Substituted  []string // secret names actually substituted
	ReqBytes     int64
	RespBytes    int64
	Status       int    // upstream status, or the 403 openclose returned
	Client       string // SNI / process name for TLSFailed rows, else ""
	PrevHash     string // hex sha256 of the previous row
	Hash         string // hex sha256 of this row (excluding Hash itself)
}
