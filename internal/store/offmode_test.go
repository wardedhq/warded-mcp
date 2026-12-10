// SPDX-License-Identifier: GPL-3.0-or-later

package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

// simulateOldBuild makes this package behave like the build before M5
// (schema version 2, no opt-in authority schema) until the test ends.
func simulateOldBuild(t *testing.T) {
	t.Helper()
	saved, savedMax := schemaVersion, maxKnownVersion
	schemaVersion, maxKnownVersion = 2, 2
	t.Cleanup(func() { schemaVersion, maxKnownVersion = saved, savedMax })
}

// TestOldBuildOpensUnoptedDB checks that a database this build created and
// used without opting in to per-agent permissions still opens in the build
// before M5, at schema version 2.
func TestOldBuildOpensUnoptedDB(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "warded.db")
	s, err := Open(ctx, path, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutSetting(ctx, "k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	simulateOldBuild(t)
	s, err = Open(ctx, path, testKey(1))
	if err != nil {
		t.Fatalf("the build before M5 cannot open the database: %v", err)
	}
	defer s.Close()
	var v int
	if err := s.DB.QueryRowContext(ctx, `SELECT schema_version FROM warded_meta`).Scan(&v); err != nil || v != 2 {
		t.Fatalf("schema_version = %d (%v), want 2", v, err)
	}
	if got, err := s.GetSetting(ctx, "k"); err != nil || string(got) != "v" {
		t.Fatalf("setting = %q, %v", got, err)
	}
}

// TestOptedInDBRefusedByOldBuild checks that a database at the opt-in
// authority version opens in this build (unchanged) and that the build
// before M5 refuses it cleanly, with its standard message.
func TestOptedInDBRefusedByOldBuild(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "warded.db")
	s, err := Open(ctx, path, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE warded_meta SET schema_version = ?`, AuthorityVersion); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path, testKey(1))
	if err != nil {
		t.Fatalf("this build refuses an opted-in database: %v", err)
	}
	var v int
	if err := s.DB.QueryRowContext(ctx, `SELECT schema_version FROM warded_meta`).Scan(&v); err != nil || v != AuthorityVersion {
		t.Fatalf("schema_version = %d (%v) after reopening, want %d", v, err, AuthorityVersion)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	simulateOldBuild(t)
	_, err = Open(ctx, path, testKey(1))
	want := "database schema version 3 is newer than this build supports (2)"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("old build: %v, want %q", err, want)
	}
}

// TestNewerVersionRefused checks that a version newer than the opt-in
// authority schema is refused by this build.
func TestNewerVersionRefused(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "warded.db")
	s, err := Open(ctx, path, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.ExecContext(ctx, `UPDATE warded_meta SET schema_version = ?`, AuthorityVersion+1); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = Open(ctx, path, testKey(1))
	if err == nil || !strings.Contains(err.Error(), "database schema version 4 is newer than this build supports (3)") {
		t.Fatalf("Open = %v", err)
	}
}
