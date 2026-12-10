package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// migrations are applied in order; migrations[i] brings the schema from
// version i to i+1. Every table is prefixed warded_ so it never collides
// with whatsmeow's sqlstore tables living in the same database.
var migrations = []string{
	// v1
	`
CREATE TABLE warded_chats (
	jid             TEXT PRIMARY KEY NOT NULL,
	name            TEXT NOT NULL DEFAULT '',
	is_group        INTEGER NOT NULL DEFAULT 0,
	last_message_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX warded_chats_last ON warded_chats (last_message_at DESC);

-- seq is an explicit INTEGER PRIMARY KEY so the rowid used by the FTS
-- external-content index stays stable across VACUUM; (chat_jid, id) is the
-- logical key.
CREATE TABLE warded_messages (
	seq         INTEGER PRIMARY KEY,
	chat_jid    TEXT NOT NULL,
	id          TEXT NOT NULL,
	sender_jid  TEXT NOT NULL DEFAULT '',
	sender_name TEXT NOT NULL DEFAULT '',
	from_me     INTEGER NOT NULL DEFAULT 0,
	ts          INTEGER NOT NULL DEFAULT 0,
	text        TEXT NOT NULL DEFAULT '',
	media_type  TEXT NOT NULL DEFAULT '',
	caption     TEXT NOT NULL DEFAULT '',
	file_name   TEXT NOT NULL DEFAULT '',
	quoted_id   TEXT NOT NULL DEFAULT '',
	UNIQUE (chat_jid, id)
);
CREATE INDEX warded_messages_chat_ts ON warded_messages (chat_jid, ts DESC);
CREATE INDEX warded_messages_ts ON warded_messages (ts);

CREATE VIRTUAL TABLE warded_messages_fts USING fts5 (
	text, caption, file_name, sender_name,
	content='warded_messages',
	content_rowid='seq',
	tokenize='unicode61 remove_diacritics 2'
);

CREATE TRIGGER warded_messages_ai AFTER INSERT ON warded_messages BEGIN
	INSERT INTO warded_messages_fts (rowid, text, caption, file_name, sender_name)
	VALUES (new.seq, new.text, new.caption, new.file_name, new.sender_name);
END;
CREATE TRIGGER warded_messages_ad AFTER DELETE ON warded_messages BEGIN
	INSERT INTO warded_messages_fts (warded_messages_fts, rowid, text, caption, file_name, sender_name)
	VALUES ('delete', old.seq, old.text, old.caption, old.file_name, old.sender_name);
END;
CREATE TRIGGER warded_messages_au AFTER UPDATE ON warded_messages BEGIN
	INSERT INTO warded_messages_fts (warded_messages_fts, rowid, text, caption, file_name, sender_name)
	VALUES ('delete', old.seq, old.text, old.caption, old.file_name, old.sender_name);
	INSERT INTO warded_messages_fts (rowid, text, caption, file_name, sender_name)
	VALUES (new.seq, new.text, new.caption, new.file_name, new.sender_name);
END;

CREATE TABLE warded_settings (
	key   TEXT PRIMARY KEY NOT NULL,
	value BLOB
);
`,
	// v2: FTS5 secure-delete, so deleting a message (retention purge,
	// edit) removes its tokens from the index segments instead of only
	// writing delete markers; then rewrite the index once so tokens of
	// rows deleted before this migration are dropped too.
	`
INSERT INTO warded_messages_fts (warded_messages_fts, rank) VALUES ('secure-delete', 1);
INSERT INTO warded_messages_fts (warded_messages_fts) VALUES ('optimize');
`,
}

// schemaVersion is the schema version this build migrates every database
// to.
var schemaVersion = len(migrations)

// AuthorityVersion is the version of the opt-in per-agent permission
// schema. migrate never creates it: authstore.Enable does, for an install
// whose user turns per-agent permissions on, so a database that never
// opted in stays at schemaVersion, byte for byte, and older builds keep
// opening it. They refuse an opted-in database with the message below.
const AuthorityVersion = 3

// maxKnownVersion is the newest schema version this build opens.
var maxKnownVersion = AuthorityVersion

func (s *Store) migrate(ctx context.Context) error {
	tx, err := s.DB.BeginTx(ctx, nil) // _txlock=immediate: serialises concurrent openers
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // no-op after a successful Commit

	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS warded_meta (
	schema_version INTEGER NOT NULL
)`); err != nil {
		return err
	}
	var v int
	err = tx.QueryRowContext(ctx, `SELECT schema_version FROM warded_meta LIMIT 1`).Scan(&v)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.ExecContext(ctx, `INSERT INTO warded_meta (schema_version) VALUES (0)`); err != nil {
			return err
		}
	case err != nil:
		return err
	}
	if v > maxKnownVersion {
		return fmt.Errorf("store: database schema version %d is newer than this build supports (%d)", v, maxKnownVersion)
	}
	for ; v < len(migrations); v++ {
		if _, err := tx.ExecContext(ctx, migrations[v]); err != nil {
			return fmt.Errorf("store: migration to v%d: %w", v+1, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE warded_meta SET schema_version = ?`, v); err != nil {
		return err
	}
	return tx.Commit()
}
