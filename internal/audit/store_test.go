package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state", "audit.db")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, path
}

func TestOpenCreatesFileWithModes(t *testing.T) {
	_, path := openTemp(t)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("db mode = %o, want 0600", fi.Mode().Perm())
	}
	di, _ := os.Stat(filepath.Dir(path))
	if di.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %o, want 0700", di.Mode().Perm())
	}
}

func TestAppendQueryVerify(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	sess := NewSessionID()
	if len(sess) != 26 {
		t.Fatalf("session id %q is not a ULID", sess)
	}
	rows := []Row{
		{Session: sess, Host: "api.stripe.example", Method: "POST", Path: "/v1/charges", Outcome: Substituted, Substituted: []string{"STRIPE_SECRET_KEY"}, Status: 200},
		{Session: sess, Host: "evil.example", Method: "GET", Path: "/", Outcome: Refused, Reason: "placeholder-to-unbound-host", Placeholders: []string{"OC_SECRET_STRIPE_SECRET_KEY"}, Status: 403},
		{Session: "other", Host: "api.anthropic.example", Method: "POST", Path: "/v1/messages", Outcome: Allowed, Status: 200},
	}
	for i := range rows {
		if err := s.Append(ctx, &rows[i]); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
		if rows[i].ID != int64(i+1) {
			t.Errorf("row %d: ID = %d", i, rows[i].ID)
		}
		if rows[i].Time.IsZero() || rows[i].Hash == "" {
			t.Errorf("row %d: Time/Hash not filled", i)
		}
	}
	if rows[0].PrevHash != genesisHash {
		t.Errorf("first PrevHash = %s", rows[0].PrevHash)
	}
	if rows[1].PrevHash != rows[0].Hash || rows[2].PrevHash != rows[1].Hash {
		t.Error("chain links wrong")
	}

	all, err := s.Query(ctx, Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 || all[0].ID != 3 || all[2].ID != 1 {
		t.Fatalf("Query all: got %d rows, first id %d", len(all), all[0].ID)
	}
	if all[1].Placeholders[0] != "OC_SECRET_STRIPE_SECRET_KEY" || all[2].Substituted[0] != "STRIPE_SECRET_KEY" {
		t.Error("JSON list columns did not round-trip")
	}

	refused, err := s.Query(ctx, Filter{Refused: true})
	if err != nil || len(refused) != 1 || refused[0].Reason != "placeholder-to-unbound-host" {
		t.Fatalf("Refused filter: %v %+v", err, refused)
	}
	bySess, _ := s.Query(ctx, Filter{Session: sess, Limit: 1})
	if len(bySess) != 1 || bySess[0].ID != 2 {
		t.Fatalf("Session+Limit filter: %+v", bySess)
	}
	since, _ := s.Query(ctx, Filter{Since: time.Now().Add(time.Hour)})
	if len(since) != 0 {
		t.Errorf("Since in the future returned %d rows", len(since))
	}

	n, err := s.Verify(ctx)
	if err != nil || n != 3 {
		t.Fatalf("Verify: n=%d err=%v", n, err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		if err := s.Append(ctx, &Row{Session: "s", Host: "h", Method: "GET", Path: "/", Outcome: Allowed, Status: 200}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec("UPDATE events SET host = 'evil.example' WHERE id = 2"); err != nil {
		t.Fatal(err)
	}
	n, err := s.Verify(ctx)
	if err == nil {
		t.Fatal("Verify passed after tampering")
	}
	if !strings.Contains(err.Error(), "row 2") || n != 1 {
		t.Errorf("Verify error = %v (n=%d), want to name row 2", err, n)
	}

	// Deleting a middle row breaks the id sequence / link.
	if _, err := s.db.Exec("UPDATE events SET host = 'h' WHERE id = 2"); err != nil {
		t.Fatal(err)
	}
	// Restore original hash by recomputing is impossible for the tamperer
	// without the chain; simulate a delete instead.
	if _, err := s.db.Exec("DELETE FROM events WHERE id = 3"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Verify(ctx); err == nil || !strings.Contains(err.Error(), "row") {
		t.Errorf("Verify after delete = %v", err)
	}
}

func TestReopenContinuesChain(t *testing.T) {
	s, path := openTemp(t)
	ctx := context.Background()
	r1 := Row{Session: "s", Host: "h", Method: "GET", Path: "/", Outcome: Allowed}
	if err := s.Append(ctx, &r1); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	r2 := Row{Session: "s", Host: "h", Method: "GET", Path: "/", Outcome: Allowed}
	if err := s2.Append(ctx, &r2); err != nil {
		t.Fatal(err)
	}
	if r2.ID != 2 || r2.PrevHash != r1.Hash {
		t.Errorf("chain not continued: id=%d prev=%s want %s", r2.ID, r2.PrevHash, r1.Hash)
	}
	if n, err := s2.Verify(ctx); err != nil || n != 2 {
		t.Errorf("Verify: %d %v", n, err)
	}
}

func TestAppendFailsAfterClose(t *testing.T) {
	s, _ := openTemp(t)
	_ = s.Close()
	err := s.Append(context.Background(), &Row{Host: "h"})
	if err == nil {
		t.Fatal("Append on closed store succeeded")
	}
}

func TestOpenReadOnlyDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := Open(filepath.Join(dir, "audit.db")); err == nil {
		t.Fatal("Open in a read-only dir succeeded")
	}
}

func TestConcurrentAppendsKeepChain(t *testing.T) {
	s, _ := openTemp(t)
	ctx := context.Background()
	done := make(chan error, 20)
	for i := 0; i < 20; i++ {
		go func() {
			done <- s.Append(ctx, &Row{Session: "s", Host: "h", Method: "GET", Path: "/", Outcome: Allowed})
		}()
	}
	for i := 0; i < 20; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.Verify(ctx); err != nil || n != 20 {
		t.Fatalf("Verify: %d %v", n, err)
	}
}
