// SPDX-License-Identifier: GPL-3.0-or-later

package authstore

import (
	"context"
	"database/sql"
)

// durableTx is an IMMEDIATE transaction that is on the disk once Commit
// returned: a power loss right after it cannot undo it. The store's other
// writes do not wait for the disk (synchronous=NORMAL in WAL mode), so a
// power loss may drop the last ones. That is not enough here: after a
// commit an owner command replaces the previous owner key in the keychain,
// or releases a statement it signed, and neither can be taken back.
type durableTx struct {
	*sql.Tx
	conn *sql.Conn
}

// beginDurable starts a durableTx on a connection of its own. Call close
// when done with it, whether or not it was committed.
func beginDurable(ctx context.Context, db *sql.DB) (*durableTx, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	d := &durableTx{conn: conn}
	// fullfsync (macOS only): fsync alone leaves the data in the cache of
	// the drive there.
	if _, err := conn.ExecContext(ctx, `PRAGMA synchronous=FULL; PRAGMA fullfsync=ON`); err != nil {
		d.close(ctx)
		return nil, err
	}
	if d.Tx, err = conn.BeginTx(ctx, nil); err != nil { // _txlock=immediate
		d.close(ctx)
		return nil, err
	}
	return d, nil
}

// close rolls the transaction back unless it was committed, and gives the
// connection back to the pool with the store's settings.
func (d *durableTx) close(ctx context.Context) {
	if d.Tx != nil {
		_ = d.Rollback()
	}
	_, _ = d.conn.ExecContext(context.WithoutCancel(ctx), `PRAGMA synchronous=NORMAL; PRAGMA fullfsync=OFF`)
	_ = d.conn.Close()
}
