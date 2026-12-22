// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ncruces/go-sqlite3/util/vfsutil"
	"github.com/ncruces/go-sqlite3/vfs"
	"github.com/ncruces/go-sqlite3/vfs/xts"

	"github.com/wardedhq/warded-mcp/internal/audit"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// powerVFS is the OS file system under SQLite, recording the bytes each
// file had when it was last synced: what a power loss is sure to leave.
type powerVFS struct {
	vfs.VFS
	mu     sync.Mutex
	synced map[string][]byte
}

type powerFile struct {
	vfs.File
	v    *powerVFS
	path string
}

func (v *powerVFS) OpenFilename(name *vfs.Filename, flags vfs.OpenFlag) (vfs.File, vfs.OpenFlag, error) {
	f, out, err := vfsutil.WrapOpenFilename(v.VFS, name, flags)
	if err != nil || name == nil {
		return f, out, err
	}
	return &powerFile{File: f, v: v, path: name.String()}, out, nil
}

func (v *powerVFS) Delete(name string, syncDir bool) error {
	v.mu.Lock()
	delete(v.synced, filepath.Base(name))
	v.mu.Unlock()
	return v.VFS.Delete(name, syncDir)
}

func (f *powerFile) SharedMemory() vfs.SharedMemory { return vfsutil.WrapSharedMemory(f.File) }

func (f *powerFile) Unwrap() vfs.File { return f.File }

func (f *powerFile) Sync(flags vfs.SyncFlag) error {
	if err := f.File.Sync(flags); err != nil {
		return err
	}
	b, err := os.ReadFile(f.path)
	if err != nil {
		return err
	}
	f.v.mu.Lock()
	defer f.v.mu.Unlock()
	f.v.synced[filepath.Base(f.path)] = b
	return nil
}

// TestUpdateSurvivesPowerLoss: once Update returned, what it wrote is on
// the disk. The previous owner key is destroyed right after a rotation's
// commit, so losing that commit would leave a key the database does not
// know (and a second rotation of the same state to sign).
func TestUpdateSurvivesPowerLoss(t *testing.T) {
	v := &powerVFS{VFS: vfs.Find(""), synced: map[string][]byte{}}
	encrypted := vfs.Find("xts")
	vfs.Register("xts", xts.Wrap(v, nil))
	t.Cleanup(func() { vfs.Register("xts", encrypted) })

	ctx := context.Background()
	h := newHarness(t, true)
	if err := h.as.Update(ctx, "first", func(tx *Tx) error {
		return tx.PutSetting(SettingOwnerMode, []byte(OwnerModeWarded))
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.as.Update(ctx, "second", func(tx *Tx) error {
		if err := tx.PutSetting(SettingOwner, []byte("did:warded:x")); err != nil {
			return err
		}
		_, err := tx.AppendLog(LogEntry{Kind: LogKeyEvent, ObjectID: "sha256:e2", ObjectSHA256: sum("e2"), At: 100})
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// The power goes now: the database is still open, and only what was
	// synced is left.
	after := filepath.Join(t.TempDir(), "warded.db")
	v.mu.Lock()
	for name, b := range v.synced {
		if err := os.WriteFile(filepath.Join(filepath.Dir(after), name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	v.mu.Unlock()
	st, err := store.Open(ctx, after, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatalf("open what the power loss left: %v", err)
	}
	defer func() { _ = st.Close() }()
	lg, err := audit.New(ctx, st, bytes.Repeat([]byte{7}, audit.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	as, err := New(st, lg, h.master)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := as.Snapshot(ctx)
	if err != nil {
		t.Fatalf("after a power loss: %v", err)
	}
	if snap.Owner() != "did:warded:x" || len(snap.Log) != 1 || snap.Log[0].ObjectID != "sha256:e2" {
		t.Fatalf("a committed update did not survive a power loss: owner %q, %d log entries", snap.Owner(), len(snap.Log))
	}
}

// TestUpdateRestoresConnection: only the authority transactions wait for
// the disk. The connection goes back to the pool as it was, whether the
// transaction was committed or not.
func TestUpdateRestoresConnection(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, true)
	h.st.DB.SetMaxOpenConns(1)
	type querier interface {
		QueryRowContext(context.Context, string, ...any) *sql.Row
	}
	mode := func(q querier, name string) (n int) {
		t.Helper()
		if err := q.QueryRowContext(ctx, "PRAGMA "+name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	normal := mode(h.st.DB, "synchronous")
	for _, fail := range []error{nil, os.ErrInvalid} {
		_ = h.as.Update(ctx, "mode", func(tx *Tx) error {
			if s, f := mode(tx.SQL(), "synchronous"), mode(tx.SQL(), "fullfsync"); s != 2 || f != 1 {
				t.Errorf("in Update: synchronous=%d fullfsync=%d, want 2 (FULL) and 1", s, f)
			}
			return fail
		})
		if s, f := mode(h.st.DB, "synchronous"), mode(h.st.DB, "fullfsync"); s != normal || s != 1 || f != 0 {
			t.Errorf("after Update (%v): synchronous=%d fullfsync=%d, want 1 (NORMAL) and 0", fail, s, f)
		}
	}
	if n := mode(h.st.DB, "checkpoint_fullfsync"); n != 1 {
		t.Errorf("checkpoint_fullfsync=%d, want 1", n)
	}
}
