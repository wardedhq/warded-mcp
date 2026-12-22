package store

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
	"github.com/ncruces/go-sqlite3/ext/fts5"

	// Registers the "xts" (AES-XTS) encrypting VFS. The "adiantum" VFS was
	// the first choice but its module (lukechampine.com/adiantum) is not in
	// go.sum; see vfsName.
	_ "github.com/ncruces/go-sqlite3/vfs/xts"
)

// KeySize is the required database key length in bytes.
const KeySize = 32

// vfsName is the encrypting SQLite VFS. Changing it makes existing
// databases unreadable.
const vfsName = "xts"

// cipherKeyInfo binds the expanded VFS key to its purpose.
const cipherKeyInfo = "warded/store/aes-256-xts/v1"

// cipherKey expands the 32-byte database key into the 64-byte key that
// selects AES-256-XTS (two independent AES-256 keys) with HKDF-SHA256.
func cipherKey(key []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, key, nil, cipherKeyInfo, 64)
}

// maxOpenConns bounds the pool: each connection carries its own Wasm
// sandbox, so keep it small.
const maxOpenConns = 4

// errBadKeySize is returned for keys that are not exactly KeySize bytes.
var errBadKeySize = fmt.Errorf("store: key must be exactly %d bytes", KeySize)

func open(ctx context.Context, path string, key []byte) (*Store, error) {
	if len(key) != KeySize {
		return nil, errBadKeySize
	}
	if path == "" {
		return nil, errors.New("store: empty database path")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: resolve database path: %w", err)
	}

	existed, err := prepareFile(abs)
	if err != nil {
		return nil, err
	}

	// The key is kept only inside this closure (never in the DSN, which
	// could surface in errors or URI parameters).
	ck, err := cipherKey(key)
	if err != nil {
		return nil, errors.New("store: derive database cipher key")
	}
	hexKey := hex.EncodeToString(ck)
	clear(ck)

	if existed {
		// Check the key on an immutable, read-only connection first: it
		// never touches the WAL or journal, so a wrong key cannot cause
		// SQLite to recover, checkpoint or delete anything.
		if err := probeKey(ctx, abs, hexKey); err != nil {
			return nil, err
		}
	}

	db, err := driver.Open(dsn(abs, "_txlock=immediate"), func(c *sqlite3.Conn) error {
		return initConn(c, hexKey)
	})
	if err != nil {
		return nil, mapOpenErr(err)
	}
	db.SetMaxOpenConns(maxOpenConns)
	db.SetMaxIdleConns(maxOpenConns)

	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, mapOpenErr(err)
	}
	s := &Store{DB: db}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, mapOpenErr(err)
	}
	tightenPerms(abs)
	return s, nil
}

// prepareFile creates a missing database file with mode 0600 and reports
// whether a non-empty file already existed.
func prepareFile(abs string) (existed bool, err error) {
	fi, err := os.Stat(abs)
	switch {
	case err == nil:
		if !fi.Mode().IsRegular() {
			return false, errors.New("store: database path is not a regular file")
		}
		return fi.Size() > 0, nil
	case errors.Is(err, fs.ErrNotExist):
		f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				// Lost a race with another creator: treat as existing.
				return prepareFile(abs)
			}
			return false, fmt.Errorf("store: create database file: %w", err)
		}
		if err := f.Close(); err != nil {
			return false, fmt.Errorf("store: create database file: %w", err)
		}
		return false, nil
	default:
		return false, fmt.Errorf("store: stat database file: %w", err)
	}
}

// dsn builds a file: URI for SQLite with the encrypting VFS. It never
// contains key material.
func dsn(abs, extra string) string {
	p := filepath.ToSlash(abs)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p // Windows drive paths: file:///C:/...
	}
	u := url.URL{Scheme: "file", Path: p, OmitHost: true}
	q := "vfs=" + vfsName
	if extra != "" {
		q += "&" + extra
	}
	u.RawQuery = q
	return u.String()
}

func probeKey(ctx context.Context, abs, hexKey string) error {
	c, err := sqlite3.OpenContext(ctx, dsn(abs, "mode=ro&immutable=1"))
	if err != nil {
		return mapOpenErr(err)
	}
	defer c.Close()
	if err := setKey(c, hexKey); err != nil {
		return err
	}
	stmt, _, err := c.Prepare(`SELECT count(*) FROM sqlite_master`)
	if err != nil {
		return mapOpenErr(err)
	}
	defer stmt.Close()
	stmt.Step()
	if err := stmt.Err(); err != nil {
		return mapOpenErr(err)
	}
	return nil
}

func setKey(c *sqlite3.Conn, hexKey string) error {
	if err := c.Exec(`PRAGMA hexkey='` + hexKey + `'`); err != nil {
		// Do not wrap err: keep anything key-related out of messages.
		return errors.New("store: could not set the database key")
	}
	return nil
}

// initConn runs on every new pooled connection. The key must be set
// before anything reads the database. checkpoint_fullfsync matters on macOS
// only: without it a checkpoint could restart the WAL while the pages it
// copied are still in the cache of the drive, and lose commits that were
// already on the disk (authstore.Store.Update).
func initConn(c *sqlite3.Conn, hexKey string) error {
	if err := setKey(c, hexKey); err != nil {
		return err
	}
	if err := fts5.Register(c); err != nil {
		return fmt.Errorf("store: register fts5: %w", err)
	}
	return c.Exec(`PRAGMA busy_timeout=5000;
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA temp_store=MEMORY;
PRAGMA secure_delete=ON;
PRAGMA checkpoint_fullfsync=ON;`)
}

// mapOpenErr turns "file is not a database" into ErrWrongKey.
func mapOpenErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sqlite3.NOTADB) {
		return ErrWrongKey
	}
	return fmt.Errorf("store: open database: %w", err)
}

// tightenPerms forces 0600 on the database and its WAL/SHM side files.
func tightenPerms(abs string) {
	for _, p := range []string{abs, abs + "-wal", abs + "-shm", abs + "-journal"} {
		if _, err := os.Stat(p); err == nil {
			_ = os.Chmod(p, 0o600)
		}
	}
}
