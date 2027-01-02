package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/jaxsonoles/openclose/internal/audit"
	"github.com/jaxsonoles/openclose/internal/paths"
)

func auditOutcome(s string) audit.Outcome { return audit.Outcome(s) }

// cmdLog: openclose log [--refused] [--session ID] [--since 24h] [-n 50] [--verify]
func cmdLog(args []string) int {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	refused := fs.Bool("refused", false, "only refused requests")
	session := fs.String("session", "", "only this session ULID")
	since := fs.Duration("since", 0, "only rows newer than this (e.g. 24h)")
	limit := fs.Int("n", 50, "max rows (0 = all)")
	verify := fs.Bool("verify", false, "walk the hash chain and report tampering")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: openclose log [--refused] [--session ID] [--since 24h] [-n 50] [--verify]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if _, err := os.Stat(paths.AuditDB()); err != nil {
		fmt.Println("openclose: no audit log yet (nothing has run)")
		return 0
	}
	store, err := audit.Open(paths.AuditDB())
	if err != nil {
		return fail(err)
	}
	defer store.Close()
	ctx := context.Background()

	if *verify {
		n, err := store.Verify(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "openclose: audit chain BROKEN after %d row(s): %v\n", n, err)
			return 1
		}
		fmt.Printf("openclose: audit chain intact, %d row(s)\n", n)
		return 0
	}

	f := audit.Filter{Session: *session, Refused: *refused, Limit: *limit}
	if *since > 0 {
		f.Since = time.Now().Add(-*since)
	}
	rows, err := store.Query(ctx, f)
	if err != nil {
		return fail(err)
	}
	if len(rows) == 0 {
		fmt.Println("openclose: no matching rows")
		return 0
	}
	// Oldest first reads naturally in a terminal.
	for i := len(rows) - 1; i >= 0; i-- {
		fmt.Println(formatRow(rows[i]))
	}
	return 0
}

func formatRow(r audit.Row) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %-11s %-6s %s%s", r.Time.Local().Format("2006-01-02 15:04:05"), r.Outcome, r.Method, r.Host, r.Path)
	if r.Status != 0 {
		fmt.Fprintf(&b, " %d", r.Status)
	}
	if len(r.Substituted) > 0 {
		fmt.Fprintf(&b, " subst=%s", strings.Join(r.Substituted, ","))
	} else if len(r.Placeholders) > 0 {
		fmt.Fprintf(&b, " seen=%s", strings.Join(r.Placeholders, ","))
	}
	if r.Reason != "" {
		fmt.Fprintf(&b, " reason=%s", r.Reason)
	}
	if r.Client != "" {
		fmt.Fprintf(&b, " client=%s", r.Client)
	}
	return audit.Printable(b.String())
}

func init() { commands["log"] = cmdLog }
