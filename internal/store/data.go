package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Limits applied by the query helpers.
const (
	maxMessagesLimit = 200
	maxChatsLimit    = 500
	maxSearchTerms   = 32
	maxQueryLen      = 1024
)

// ErrEmptyQuery is returned by SearchMessages for a blank query.
var ErrEmptyQuery = errors.New("store: empty search query")

func clamp(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

// Times are stored as Unix nanoseconds; the zero time is stored as 0.
func toDB(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}

func fromDB(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) upsertChat(ctx context.Context, c Chat) error {
	if c.JID == "" {
		return errors.New("store: chat JID is empty")
	}
	_, err := s.DB.ExecContext(ctx, `
INSERT INTO warded_chats (jid, name, is_group, last_message_at) VALUES (?, ?, ?, ?)
ON CONFLICT (jid) DO UPDATE SET
	name = CASE WHEN excluded.name <> '' THEN excluded.name ELSE warded_chats.name END,
	is_group = max(warded_chats.is_group, excluded.is_group),
	last_message_at = max(warded_chats.last_message_at, excluded.last_message_at)`,
		c.JID, c.Name, b2i(c.IsGroup), toDB(c.LastMessageAt))
	return err
}

func (s *Store) insertMessage(ctx context.Context, m Message) error {
	if m.ChatJID == "" || m.ID == "" {
		return errors.New("store: message chat JID and ID are required")
	}
	// A message arriving again with the same (chat, id) is an edit or a
	// duplicate (history sync): non-empty fields replace the stored ones,
	// empty ones never erase known data, and the original timestamp is kept.
	// Message IDs are chosen by the sending client, so an update is applied
	// only when it comes from the same author: from_me must match and the
	// sender must be the stored one. A different sender reusing an ID (or
	// forging an edit) can never rewrite someone else's message, and nothing
	// can turn a message into, or out of, one "sent by the user".
	_, err := s.DB.ExecContext(ctx, `
INSERT INTO warded_messages
	(chat_jid, id, sender_jid, sender_name, from_me, ts, text, media_type, caption, file_name, quoted_id)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (chat_jid, id) DO UPDATE SET
	sender_jid  = CASE WHEN excluded.sender_jid  <> '' THEN excluded.sender_jid  ELSE sender_jid  END,
	sender_name = CASE WHEN excluded.sender_name <> '' THEN excluded.sender_name ELSE sender_name END,
	text        = CASE WHEN excluded.text        <> '' THEN excluded.text        ELSE text        END,
	media_type  = CASE WHEN excluded.media_type  <> '' THEN excluded.media_type  ELSE media_type  END,
	caption     = CASE WHEN excluded.caption     <> '' THEN excluded.caption     ELSE caption     END,
	file_name   = CASE WHEN excluded.file_name   <> '' THEN excluded.file_name   ELSE file_name   END,
	quoted_id   = CASE WHEN excluded.quoted_id   <> '' THEN excluded.quoted_id   ELSE quoted_id   END,
	ts          = CASE WHEN ts = 0 THEN excluded.ts ELSE ts END
WHERE excluded.from_me = from_me
  AND (excluded.sender_jid = '' OR sender_jid = '' OR excluded.sender_jid = sender_jid)
  AND ((excluded.sender_jid  <> '' AND excluded.sender_jid  IS NOT sender_jid)
   OR (excluded.sender_name <> '' AND excluded.sender_name IS NOT sender_name)
   OR (excluded.text        <> '' AND excluded.text        IS NOT text)
   OR (excluded.media_type  <> '' AND excluded.media_type  IS NOT media_type)
   OR (excluded.caption     <> '' AND excluded.caption     IS NOT caption)
   OR (excluded.file_name   <> '' AND excluded.file_name   IS NOT file_name)
   OR (excluded.quoted_id   <> '' AND excluded.quoted_id   IS NOT quoted_id)
   OR (ts = 0 AND excluded.ts <> 0))`,
		m.ChatJID, m.ID, m.SenderJID, m.SenderName, b2i(m.FromMe), toDB(m.Timestamp),
		m.Text, m.MediaType, m.Caption, m.FileName, m.QuotedID)
	return err
}

const chatCols = `jid, name, is_group, last_message_at`

func scanChat(sc interface{ Scan(...any) error }) (Chat, error) {
	var c Chat
	var isGroup int
	var last int64
	if err := sc.Scan(&c.JID, &c.Name, &isGroup, &last); err != nil {
		return Chat{}, err
	}
	c.IsGroup = isGroup != 0
	c.LastMessageAt = fromDB(last)
	return c, nil
}

// escapeLike escapes LIKE wildcards; use with ESCAPE '\'.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

func (s *Store) listChats(ctx context.Context, o ListChatsOpts) ([]Chat, error) {
	limit := clamp(o.Limit, 1, maxChatsLimit)
	var rows *sql.Rows
	var err error
	if o.Query == "" {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+chatCols+` FROM warded_chats
ORDER BY last_message_at DESC, jid LIMIT ?`, limit)
	} else {
		pat := "%" + escapeLike(o.Query) + "%"
		rows, err = s.DB.QueryContext(ctx, `SELECT `+chatCols+` FROM warded_chats
WHERE name LIKE ?1 ESCAPE '\' OR jid LIKE ?1 ESCAPE '\'
ORDER BY last_message_at DESC, jid LIMIT ?2`, pat, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Chat
	for rows.Next() {
		c, err := scanChat(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) getChat(ctx context.Context, jid string) (Chat, error) {
	return scanChat(s.DB.QueryRowContext(ctx, `SELECT `+chatCols+` FROM warded_chats WHERE jid = ?`, jid))
}

const msgCols = `m.id, m.chat_jid, m.sender_jid, m.sender_name, m.from_me, m.ts,
	m.text, m.media_type, m.caption, m.file_name, m.quoted_id, m.seq`

func scanMessages(rows *sql.Rows) ([]Message, error) {
	defer rows.Close()
	var out []Message
	for rows.Next() {
		var m Message
		var fromMe int
		var ts int64
		if err := rows.Scan(&m.ID, &m.ChatJID, &m.SenderJID, &m.SenderName, &fromMe, &ts,
			&m.Text, &m.MediaType, &m.Caption, &m.FileName, &m.QuotedID, &m.Seq); err != nil {
			return nil, err
		}
		m.FromMe = fromMe != 0
		m.Timestamp = fromDB(ts)
		out = append(out, m)
	}
	return out, rows.Err()
}

// getMessages returns messages strictly older than before; a zero before
// means no upper bound (the latest messages).
func (s *Store) getMessages(ctx context.Context, chatJID string, before time.Time, limit int) ([]Message, error) {
	limit = clamp(limit, 1, maxMessagesLimit)
	var rows *sql.Rows
	var err error
	if before.IsZero() {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+msgCols+` FROM warded_messages m
WHERE m.chat_jid = ? ORDER BY m.ts DESC, m.seq DESC LIMIT ?`, chatJID, limit)
	} else {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+msgCols+` FROM warded_messages m
WHERE m.chat_jid = ? AND m.ts < ? ORDER BY m.ts DESC, m.seq DESC LIMIT ?`, chatJID, toDB(before), limit)
	}
	if err != nil {
		return nil, err
	}
	return scanMessages(rows)
}

// getMessagesBefore pages with the composite (ts, seq) cursor, so messages
// sharing a timestamp with the page boundary are never skipped.
func (s *Store) getMessagesBefore(ctx context.Context, chatJID string, before time.Time, beforeSeq int64, limit int) ([]Message, error) {
	limit = clamp(limit, 1, maxMessagesLimit)
	rows, err := s.DB.QueryContext(ctx, `SELECT `+msgCols+` FROM warded_messages m
WHERE m.chat_jid = ?1 AND (m.ts < ?2 OR (m.ts = ?2 AND m.seq < ?3))
ORDER BY m.ts DESC, m.seq DESC LIMIT ?4`, chatJID, toDB(before), beforeSeq, limit)
	if err != nil {
		return nil, err
	}
	return scanMessages(rows)
}

func (s *Store) getMessage(ctx context.Context, chatJID, id string) (Message, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+msgCols+` FROM warded_messages m
WHERE m.chat_jid = ? AND m.id = ?`, chatJID, id)
	if err != nil {
		return Message{}, err
	}
	msgs, err := scanMessages(rows)
	if err != nil {
		return Message{}, err
	}
	if len(msgs) == 0 {
		return Message{}, sql.ErrNoRows
	}
	return msgs[0], nil
}

// ftsQuery turns user text into a safe FTS5 expression: each whitespace
// separated term becomes a double-quoted string (internal quotes doubled),
// so no FTS operator, column filter or prefix syntax can be injected.
// Terms are implicitly ANDed.
func ftsQuery(q string) (string, error) {
	if len(q) > maxQueryLen {
		q = q[:maxQueryLen]
	}
	q = strings.ToValidUTF8(strings.ReplaceAll(q, "\x00", " "), "")
	terms := strings.Fields(q)
	if len(terms) == 0 {
		return "", ErrEmptyQuery
	}
	if len(terms) > maxSearchTerms {
		terms = terms[:maxSearchTerms]
	}
	for i, t := range terms {
		terms[i] = `"` + strings.ReplaceAll(t, `"`, `""`) + `"`
	}
	return strings.Join(terms, " "), nil
}

func (s *Store) searchMessages(ctx context.Context, query string, chatJIDs []string, limit int) ([]Message, error) {
	match, err := ftsQuery(query)
	if err != nil {
		return nil, err
	}
	if chatJIDs != nil && len(chatJIDs) == 0 {
		return nil, nil
	}
	limit = clamp(limit, 1, maxMessagesLimit)
	var rows *sql.Rows
	if chatJIDs == nil {
		rows, err = s.DB.QueryContext(ctx, `SELECT `+msgCols+`
FROM warded_messages_fts f JOIN warded_messages m ON m.seq = f.rowid
WHERE warded_messages_fts MATCH ?
ORDER BY m.ts DESC, m.seq DESC LIMIT ?`, match, limit)
	} else {
		jids, jerr := json.Marshal(chatJIDs)
		if jerr != nil {
			return nil, jerr
		}
		rows, err = s.DB.QueryContext(ctx, `SELECT `+msgCols+`
FROM warded_messages_fts f JOIN warded_messages m ON m.seq = f.rowid
WHERE warded_messages_fts MATCH ?
  AND m.chat_jid IN (SELECT value FROM json_each(?))
ORDER BY m.ts DESC, m.seq DESC LIMIT ?`, match, string(jids), limit)
	}
	if err != nil {
		return nil, err
	}
	return scanMessages(rows)
}

func (s *Store) getSetting(ctx context.Context, key string) ([]byte, error) {
	var v []byte
	err := s.DB.QueryRowContext(ctx, `SELECT value FROM warded_settings WHERE key = ?`, key).Scan(&v)
	if err != nil {
		return nil, err
	}
	if v == nil {
		v = []byte{}
	}
	return v, nil
}

func (s *Store) putSetting(ctx context.Context, key string, val []byte) error {
	if key == "" {
		return errors.New("store: setting key is empty")
	}
	if val == nil {
		val = []byte{}
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO warded_settings (key, value) VALUES (?, ?)
ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, val)
	return err
}

func (s *Store) purgeOlderThan(ctx context.Context, t time.Time) (int64, error) {
	if t.IsZero() {
		return 0, nil
	}
	res, err := s.DB.ExecContext(ctx, `DELETE FROM warded_messages WHERE ts < ?`, toDB(t))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return n, err
	}
	// The FTS index runs with secure-delete (see migration v2), so deleted
	// rows' tokens are removed from the index segments right away. Flush the
	// WAL into the main file and truncate it so old page images do not
	// linger there; best effort (a reader may hold an old snapshot).
	_, _ = s.DB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return n, nil
}

// ValidMessageID reports whether id has the shape of a WhatsApp message ID
// (a short string of letters, digits and a few separators). Message IDs
// come from the sending client and are attacker-controlled: anything else
// is dropped at ingestion and never rendered as trusted text.
func ValidMessageID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '.', c == '_', c == ':', c == '-':
		default:
			return false
		}
	}
	return true
}
