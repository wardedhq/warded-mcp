package wa

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/whatsmeow"
	"go.mau.fi/whatsmeow/proto/waE2E"
	wastore "go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/store/sqlstore"
	"go.mau.fi/whatsmeow/types"
	waLog "go.mau.fi/whatsmeow/util/log"
	"google.golang.org/protobuf/proto"

	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/store"
)

// Privacy notes on what this client sends to WhatsApp:
//
//   - It never calls SendPresence, so the account never appears "online"
//     and no typing/recording state is ever sent.
//   - It never calls MarkRead, so no read receipts (blue ticks) are sent.
//   - whatsmeow automatically acknowledges every incoming message with a
//     delivery receipt (protocol requirement, otherwise the server keeps
//     redelivering). Because presence is never set to available, these are
//     sent as "inactive" receipts, which WhatsApp does not show as read.
//     They are left as whatsmeow sends them.
//   - Outgoing messages are plain Conversation text: no link previews,
//     no mentions, no media.

// defaultDeviceName is shown in WhatsApp > Linked devices.
const defaultDeviceName = "warded"

// pairConnectWait bounds how long Pair waits for the first login after a
// successful QR scan, so the new session is fully established.
const pairConnectWait = 30 * time.Second

// logoutConnectWait bounds how long Logout waits to come online.
const logoutConnectWait = 15 * time.Second

type client struct {
	st     *store.Store
	log    zerolog.Logger
	device *wastore.Device
	cli    *whatsmeow.Client

	// ctx lives as long as the client; ingestion uses it.
	ctx    context.Context
	cancel context.CancelFunc

	connected chan struct{} // signalled (non-blocking) on events.Connected

	retry *retryGuard

	mu          sync.Mutex
	groupNames  map[string]string   // group JID -> subject (cache)
	groupLookup map[string]struct{} // groups whose info was already requested
	cutoffFn    func() time.Time    // retention cutoff (SetRetention), may be nil
}

func newClient(ctx context.Context, st *store.Store, log zerolog.Logger, deviceName string) (Client, error) {
	if st == nil || st.DB == nil {
		return nil, errors.New("wa: nil store")
	}
	waLogger := waLog.Zerolog(whatsmeowLogger(log))

	container := sqlstore.NewWithDB(st.DB, "sqlite3", waLogger.Sub("Database"))
	if err := container.Upgrade(ctx); err != nil {
		return nil, fmt.Errorf("wa: upgrading session tables: %w", err)
	}
	device, err := container.GetFirstDevice(ctx)
	if err != nil {
		return nil, fmt.Errorf("wa: loading device session: %w", err)
	}

	deviceName = strings.TrimSpace(deviceName)
	if deviceName == "" {
		deviceName = defaultDeviceName
	}
	// Must be set before pairing; it is what the phone shows.
	wastore.DeviceProps.Os = proto.String(deviceName)

	cctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	c := &client{
		st:          st,
		log:         log.With().Str("component", "wa").Logger(),
		device:      device,
		cli:         whatsmeow.NewClient(device, waLogger.Sub("Client")),
		ctx:         cctx,
		cancel:      cancel,
		connected:   make(chan struct{}, 1),
		groupNames:  make(map[string]string),
		groupLookup: make(map[string]struct{}),
		retry:       newRetryGuard(),
	}
	// Keep retrying in the background when the very first connection
	// fails (network not up yet at login, short outage): whatsmeow's
	// auto-reconnect otherwise only covers drops after a successful
	// connection, and the instance would stay disconnected for its life.
	c.cli.InitialAutoReconnect = true
	c.cli.EnableAutoReconnect = true
	// Only answer retry receipts from devices of the approved audience.
	c.cli.PreRetryCallback = c.preRetry
	c.cli.AddEventHandler(c.handleEvent)
	return c, nil
}

// whatsmeowLogger returns the logger handed to whatsmeow: at least warn,
// unless the user explicitly asked for debug (or trace) logs.
func whatsmeowLogger(log zerolog.Logger) zerolog.Logger {
	l := log.With().Str("component", "whatsmeow").Logger()
	if lvl := log.GetLevel(); lvl > zerolog.DebugLevel && lvl < zerolog.WarnLevel {
		l = l.Level(zerolog.WarnLevel)
	}
	return l
}

func (c *client) IsPaired() bool { return c.device.ID != nil }

func (c *client) Pair(ctx context.Context, onQR func(code string)) error {
	if c.IsPaired() {
		return errors.New("wa: already paired; run `warded logout` first to link again")
	}
	qrChan, err := c.cli.GetQRChannel(ctx)
	if err != nil {
		return fmt.Errorf("wa: preparing QR pairing: %w", err)
	}
	c.drainConnected()
	if err := c.cli.Connect(); err != nil {
		return fmt.Errorf("wa: connecting to WhatsApp: %w", err)
	}
	for {
		select {
		case <-ctx.Done():
			c.cli.Disconnect()
			return ctx.Err()
		case item, ok := <-qrChan:
			if !ok {
				c.cli.Disconnect()
				return errors.New("wa: pairing ended unexpectedly")
			}
			switch item.Event {
			case whatsmeow.QRChannelEventCode:
				if onQR != nil {
					onQR(item.Code)
				}
			case whatsmeow.QRChannelSuccess.Event:
				c.waitConnected(ctx, pairConnectWait)
				return nil
			case whatsmeow.QRChannelTimeout.Event:
				c.cli.Disconnect()
				return errors.New("wa: pairing timed out; run `warded setup` again")
			case whatsmeow.QRChannelEventError:
				c.cli.Disconnect()
				return fmt.Errorf("wa: pairing failed: %w", item.Error)
			default:
				c.cli.Disconnect()
				return fmt.Errorf("wa: pairing failed (%s)", item.Event)
			}
		}
	}
}

// drainConnected clears a stale Connected signal.
func (c *client) drainConnected() {
	select {
	case <-c.connected:
	default:
	}
}

// waitConnected waits for an events.Connected (or until timeout/ctx).
func (c *client) waitConnected(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-c.connected:
		return true
	case <-ctx.Done():
	case <-t.C:
	}
	return c.Connected()
}

func (c *client) Connect(ctx context.Context) error {
	if !c.IsPaired() {
		return ErrNotPaired
	}
	if c.cli.IsConnected() {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.cli.Connect(); err != nil {
		return fmt.Errorf("wa: connecting to WhatsApp: %w", err)
	}
	return nil
}

func (c *client) Connected() bool { return c.cli.IsConnected() && c.cli.IsLoggedIn() }

func (c *client) Resolve(ctx context.Context, chatOrPhone string) (Recipient, error) {
	j, err := parseChatOrPhone(chatOrPhone)
	if err != nil {
		return Recipient{}, err
	}
	j = normalizeUser(ctx, j, types.JID{}, c.lookupLID)
	name, saved := c.localName(ctx, j)
	return Recipient{
		JID:                 j.String(),
		Name:                name,
		NameFromAddressBook: saved,
		Phone:               phoneOf(j),
		IsGroup:             j.Server == types.GroupServer,
		IdentityChangedAt:   c.identityChangedAt(ctx, j),
	}, nil
}

// phoneOf returns the phone number (E.164 without '+') of a user JID.
func phoneOf(j types.JID) string {
	if j.Server == types.DefaultUserServer {
		return j.User
	}
	return ""
}

func (c *client) Send(ctx context.Context, d confirm.ConfirmedDraft) (string, error) {
	if !d.Valid() {
		return "", ErrInvalidDraft
	}
	if !c.Connected() {
		return "", errors.New("wa: not connected to WhatsApp; the message was not sent")
	}
	to, err := parseChatJID(d.ChatJID())
	if err != nil {
		return "", err
	}
	text := d.Text()
	id := c.cli.GenerateMessageID()
	c.recordRetryAudience(ctx, id, to)
	resp, err := c.cli.SendMessage(ctx, to, &waE2E.Message{Conversation: proto.String(text)}, whatsmeow.SendRequestExtra{ID: id})
	if err != nil {
		if deliveryUnknown(err) {
			return "", fmt.Errorf("%w: %w", ErrDeliveryUnknown, err)
		}
		return "", fmt.Errorf("wa: sending message: %w", err)
	}
	// The message is out: bookkeeping must not depend on the caller's
	// cancellation.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), bookkeepingTimeout)
	defer cancel()

	ts := resp.Timestamp
	if ts.IsZero() {
		ts = time.Now()
	}
	var sender string
	if c.device.ID != nil {
		sender = c.device.ID.ToNonAD().String()
	}
	// Storing is best effort: the message is already sent.
	m := store.Message{
		ID:        resp.ID,
		ChatJID:   to.String(),
		SenderJID: sender,
		FromMe:    true,
		Timestamp: ts,
		Text:      text,
	}
	if err := c.st.InsertMessage(ctx, m); err != nil {
		c.log.Warn().Err(err).Msg("storing sent message failed")
	}
	c.upsertChat(ctx, to, "", ts)
	return resp.ID, nil
}

// bookkeepingTimeout bounds local writes done after a message was sent.
const bookkeepingTimeout = 10 * time.Second

// deliveryUnknown reports SendMessage errors returned after the encrypted
// message was handed to the server: waiting for the acknowledgement timed
// out or was cancelled.
func deliveryUnknown(err error) bool {
	return errors.Is(err, whatsmeow.ErrMessageTimedOut) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (c *client) Logout(ctx context.Context) error {
	if !c.IsPaired() {
		return ErrNotPaired
	}
	if !c.Connected() {
		c.drainConnected()
		if err := c.cli.Connect(); err == nil {
			c.waitConnected(ctx, logoutConnectWait)
		}
	}
	var remoteErr error
	if c.Connected() {
		if remoteErr = c.cli.Logout(ctx); remoteErr == nil {
			return nil
		}
	} else {
		remoteErr = errors.New("could not reach WhatsApp")
	}
	// Offline or the unlink request failed: delete the local session anyway.
	c.cli.Disconnect()
	if c.device.ID != nil {
		if err := c.device.Delete(ctx); err != nil {
			return fmt.Errorf("wa: deleting local session: %w", err)
		}
	}
	return fmt.Errorf("wa: local session deleted, but the device could not be unlinked on WhatsApp (%v); remove it in WhatsApp > Linked devices", remoteErr)
}

func (c *client) Close() {
	c.cli.Disconnect()
	c.cancel()
}

// lookupLID resolves a LID from the local LID store only.
func (c *client) lookupLID(ctx context.Context, lid types.JID) (types.JID, error) {
	if c.device.LIDs == nil {
		return types.JID{}, errors.New("no LID store")
	}
	return c.device.LIDs.GetPNForLID(ctx, lid)
}
