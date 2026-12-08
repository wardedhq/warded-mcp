// Checks that whatsmeow's sqlstore works on the encrypted database.

package store

import (
	"context"
	"testing"

	"go.mau.fi/whatsmeow/store/sqlstore"
	waLog "go.mau.fi/whatsmeow/util/log"
)

func TestWhatsmeowSQLStore(t *testing.T) {
	ctx := context.Background()
	s, path := openTemp(t)
	c := sqlstore.NewWithDB(s.DB, "sqlite3", waLog.Noop)
	if err := c.Upgrade(ctx); err != nil {
		t.Fatalf("Upgrade: %v", err)
	}
	dev, err := c.GetFirstDevice(ctx)
	if err != nil || dev == nil {
		t.Fatalf("GetFirstDevice: %v", err)
	}
	// Our tables still work alongside whatsmeow's.
	if err := s.InsertMessage(ctx, Message{ID: "1", ChatJID: "c", Text: "coexist"}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Reopen: our migrations and whatsmeow's upgrade are both no-ops.
	s2, err := Open(ctx, path, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if err := sqlstore.NewWithDB(s2.DB, "sqlite3", waLog.Noop).Upgrade(ctx); err != nil {
		t.Fatalf("second Upgrade: %v", err)
	}
}
