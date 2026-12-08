// Package store is warded's single encrypted SQLite database: the WhatsApp
// session (whatsmeow sqlstore tables), chats, messages (with FTS5 search),
// settings (policy) and the audit log. It uses ncruces/go-sqlite3 (no cgo)
// with an encrypting VFS (AES-256-XTS) so the whole file, WAL and temp
// files included, is encrypted at rest.
package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrWrongKey means the database exists but could not be decrypted with the
// given key. Open must never recreate a database over an existing file.
var ErrWrongKey = errors.New("store: database cannot be decrypted with this key")

// Store wraps the shared *sql.DB.
type Store struct {
	// DB is shared with whatsmeow's sqlstore (dialect "sqlite3").
	DB *sql.DB
}

// Chat is a WhatsApp conversation.
type Chat struct {
	JID           string
	Name          string // third-party controlled (push name / group subject)
	IsGroup       bool
	LastMessageAt time.Time
}

// Message is a stored WhatsApp message. Text, SenderName, Caption and
// FileName are third-party controlled and must be wrapped as untrusted
// content before reaching a model.
type Message struct {
	ID         string
	ChatJID    string
	SenderJID  string
	SenderName string
	FromMe     bool
	Timestamp  time.Time
	Text       string
	MediaType  string // "", "image", "video", "audio", "document", "sticker"
	Caption    string
	FileName   string
	QuotedID   string
	// Seq is the local, monotonic row number (read-only; set by queries).
	// It breaks ties between messages with the same timestamp when paging.
	Seq int64
}

// ListChatsOpts filters ListChats.
type ListChatsOpts struct {
	Query string // substring on name or JID, optional
	Limit int
}

// Open opens (or creates, for a missing file) the encrypted database at path
// with the 32-byte key, applies pragmas and runs warded's own migrations.
// It returns ErrWrongKey when an existing file cannot be decrypted.
func Open(ctx context.Context, path string, key []byte) (*Store, error) {
	return open(ctx, path, key)
}

// Close closes the database.
func (s *Store) Close() error { return s.DB.Close() }

// UpsertChat inserts or updates a chat (name and last-message time).
func (s *Store) UpsertChat(ctx context.Context, c Chat) error { return s.upsertChat(ctx, c) }

// InsertMessage stores a message (idempotent on (ChatJID, ID)) and indexes it.
// An existing row is updated only by a message with the same FromMe and
// the same (non-empty) sender; otherwise the call is a no-op.
func (s *Store) InsertMessage(ctx context.Context, m Message) error { return s.insertMessage(ctx, m) }

// ListChats returns chats ordered by most recent activity.
func (s *Store) ListChats(ctx context.Context, o ListChatsOpts) ([]Chat, error) {
	return s.listChats(ctx, o)
}

// GetChat returns one chat, or sql.ErrNoRows.
func (s *Store) GetChat(ctx context.Context, jid string) (Chat, error) { return s.getChat(ctx, jid) }

// GetMessages returns up to limit messages of a chat older than before
// (zero before = now), newest first.
func (s *Store) GetMessages(ctx context.Context, chatJID string, before time.Time, limit int) ([]Message, error) {
	return s.getMessages(ctx, chatJID, before, limit)
}

// GetMessagesBefore returns up to limit messages of a chat strictly before
// the (before, beforeSeq) position in (timestamp, Seq) order, newest first.
// Unlike GetMessages it never skips messages that share the boundary's
// timestamp.
func (s *Store) GetMessagesBefore(ctx context.Context, chatJID string, before time.Time, beforeSeq int64, limit int) ([]Message, error) {
	return s.getMessagesBefore(ctx, chatJID, before, beforeSeq, limit)
}

// GetMessage returns one message by chat and ID, or sql.ErrNoRows.
func (s *Store) GetMessage(ctx context.Context, chatJID, id string) (Message, error) {
	return s.getMessage(ctx, chatJID, id)
}

// SearchMessages runs a full-text search restricted to chatJIDs (nil = all
// chats; the caller applies the read policy before calling), newest first.
// query is user text, not FTS syntax: it must be safely quoted.
func (s *Store) SearchMessages(ctx context.Context, query string, chatJIDs []string, limit int) ([]Message, error) {
	return s.searchMessages(ctx, query, chatJIDs, limit)
}

// GetSetting returns a setting value, or sql.ErrNoRows.
func (s *Store) GetSetting(ctx context.Context, key string) ([]byte, error) {
	return s.getSetting(ctx, key)
}

// PutSetting writes a setting value.
func (s *Store) PutSetting(ctx context.Context, key string, val []byte) error {
	return s.putSetting(ctx, key, val)
}

// PurgeOlderThan deletes messages older than t (and their index entries).
func (s *Store) PurgeOlderThan(ctx context.Context, t time.Time) (int64, error) {
	return s.purgeOlderThan(ctx, t)
}
