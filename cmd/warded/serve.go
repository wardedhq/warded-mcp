package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rs/zerolog"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/confirm"
	"github.com/wardedhq/warded-mcp/internal/gate"
	"github.com/wardedhq/warded-mcp/internal/lock"
	"github.com/wardedhq/warded-mcp/internal/logx"
	"github.com/wardedhq/warded-mcp/internal/mcpserver"
	"github.com/wardedhq/warded-mcp/internal/paths"
	"github.com/wardedhq/warded-mcp/internal/policy"
	"github.com/wardedhq/warded-mcp/internal/wa"
)

// cmdServe runs the MCP server. It never writes to stdout itself: stdout is
// the MCP transport. Diagnostics go to stderr through the logger.
func cmdServe(ctx context.Context, c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("serve takes no arguments")
	}
	p, err := paths.Default()
	if err != nil {
		return err
	}
	if err := p.Ensure(); err != nil {
		return err
	}
	cfg, cfgErr := loadConfig(p.Config())
	log := logx.New(c.errOut, c.logLevel(cfg))
	if cfgErr != nil {
		log.Warn().Err(cfgErr).Msg("ignoring invalid config.toml, using defaults")
	}

	transport, release := serveTransport(log)
	defer release()

	// Held shared for the whole run, including when serving read-only
	// without the connection lock, so that 'warded reset', 'logout' and
	// 'setup' (which take it exclusively) never pull the database from
	// under a running server.
	inUse, err := lock.AcquireShared(p.InUse())
	if errors.Is(err, lock.ErrHeld) {
		return errors.New("a 'warded setup', 'logout' or 'reset' is in progress on this data directory; try again when it is done")
	}
	if err != nil {
		return fmt.Errorf("take the in-use lock: %w", err)
	}
	defer func() { _ = inUse.Release() }()

	ks, master, err := c.loadInstalledKey(ctx, p)
	if err != nil {
		return explainKeyErr(err, p.DB())
	}
	e := &env{paths: p, ks: ks, master: master}
	defer e.close()
	if err := e.openStore(ctx); err != nil {
		return err
	}

	// A broken audit chain means someone tampered with the database: keep
	// reading possible but refuse every send.
	forceReadOnly := false
	if err := e.audit.Verify(ctx); err != nil {
		forceReadOnly = true
		if errors.Is(err, context.Canceled) {
			return err
		}
		log.Error().Err(err).Msg("AUDIT LOG VERIFICATION FAILED: the database may have been tampered with. " +
			"Sending is DISABLED for this session. Inspect with 'warded audit' and 'warded status'.")
	}

	loadPol := func(ctx context.Context) (policy.Policy, error) {
		pol, err := e.loadPolicy(ctx)
		if err != nil {
			return pol, err
		}
		if forceReadOnly {
			pol.WriteEnabled = false
		}
		return pol, nil
	}
	// Every tool call re-reads the policy; a shorter retention is applied
	// (purge) right away rather than at the next daily run.
	ret := newRetention()
	policyFn := func(ctx context.Context) (policy.Policy, error) {
		pol, err := loadPol(ctx)
		if err == nil {
			ret.observe(pol.RetentionDays)
		}
		return pol, err
	}

	// Cancelled before the store is closed (defers run in reverse order).
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go retentionLoop(ctx, e, loadPol, ret, log)

	// The WhatsApp connection belongs to one instance (the connection
	// lock). Another instance serves stored messages read-only and keeps
	// trying, so that it takes over when the owner exits instead of
	// staying read-only for the rest of its life.
	client := &lazyClient{}
	connDone := make(chan struct{})
	go func() {
		defer close(connDone)
		ownConnection(ctx, client, p.Lock(), lockRetryInterval, lock.Acquire,
			func(ctx context.Context) wa.Client {
				return serveConnect(ctx, e, cfg, ret.cutoffFunc(ctx, loadPol), log)
			}, log)
	}()
	// Runs before the store is closed: stop the connection first.
	defer func() {
		cancel()
		<-connDone
	}()

	err = mcpserver.Run(ctx, mcpserver.Deps{
		Store:     e.st,
		WA:        client,
		Confirmer: confirm.New(),
		Audit:     e.audit,
		Policy:    policyFn,
		Log:       log,
		Version:   version,
		Transport: transport,
		Gate:      serveGate(ctx, e, log),
		Now:       c.clock,
	})
	if err != nil && ctx.Err() != nil {
		return nil // interrupted by a signal: clean shutdown
	}
	return err
}

// serveTransport returns the MCP transport of cmdServe and the function
// that releases it. stdout is the MCP transport: the transport gets a
// private duplicate of it and fd 1 is pointed at stderr, so that a stray
// write to stdout by any dependency (fmt.Println in a library) can never
// corrupt the JSON-RPC stream. Tests replace it with an in-memory
// transport.
var serveTransport = func(log zerolog.Logger) (mcp.Transport, func()) {
	mcpOut, err := isolateStdout()
	if err != nil {
		log.Debug().Err(err).Msg("cannot isolate stdout; using it directly for MCP")
		return nil, func() {}
	}
	return &mcp.IOTransport{Reader: os.Stdin, Writer: mcpOut}, func() { _ = mcpOut.Close() }
}

// serveConnect connects to WhatsApp. Tests replace it: they never open a
// real connection.
var serveConnect = connectWA

// serveGate builds the gate of per-agent permissions. It holds no key
// (the owner key is never loaded here) and reads nothing until a call
// needs it, so it is built whether or not permissions are on: turning
// them on while this server runs takes effect at the next call. A problem
// visible now is logged; at call time the gate fails closed.
func serveGate(ctx context.Context, e *env, log zerolog.Logger) *gate.Gate {
	unavailable := "per-agent permissions are unavailable: every call that requires one will be refused"
	as, err := authstore.New(e.st, e.audit, e.master)
	if err != nil {
		log.Error().Err(err).Msg(unavailable)
		return nil
	}
	g, err := authstore.GatewayDID(e.master)
	if err != nil {
		log.Error().Err(err).Msg(unavailable)
		return nil
	}
	gt, err := gate.New(as, e.audit, g)
	if err != nil {
		log.Error().Err(err).Msg(unavailable)
		return nil
	}
	switch snap, err := as.Snapshot(ctx); {
	case errors.Is(err, authstore.ErrNotEnabled):
	case err != nil:
		log.Error().Err(err).Msg("PER-AGENT PERMISSION DATA FAILED VERIFICATION: every call that requires a permission " +
			"will be refused. Inspect with 'warded status'.")
	case snap.Gateway() != "" && snap.Gateway() != g:
		log.Error().Msg("the gateway identity recorded with the per-agent permissions is not this install's: " +
			"every call that requires a permission will be refused")
	}
	return gt
}

// lockRetryInterval is how often a read-only instance retries the
// connection lock, and the first delay before retrying a failed connection.
const lockRetryInterval = 30 * time.Second

// maxConnectBackoff caps the delay between connection attempts.
const maxConnectBackoff = 5 * time.Minute

// ownConnection takes the connection lock (retrying every interval while
// another instance holds it), connects, and publishes the client in lc.
// When connecting fails (network down at startup, not paired yet...), it
// releases the lock, so another instance may try, and tries again with
// exponential backoff until it succeeds or ctx ends. When ctx ends it
// closes the client and releases the lock.
func ownConnection(ctx context.Context, lc *lazyClient, path string, interval time.Duration,
	acquire func(string) (lock.Lock, error), connect func(context.Context) wa.Client, log zerolog.Logger,
) {
	backoff := interval
	for warned := false; ; {
		lk := acquireConnectionLock(ctx, path, interval, acquire, &warned, log)
		if lk == nil {
			return
		}
		if cl := connect(ctx); cl != nil {
			lc.set(cl)
			<-ctx.Done()
			lc.closeClient()
			_ = lk.Release()
			return
		}
		_ = lk.Release()
		log.Warn().Dur("retry_in", backoff).Msg("no WhatsApp connection; serving stored messages read-only and retrying")
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, max(interval, maxConnectBackoff))
	}
}

// acquireConnectionLock retries acquire every interval until it succeeds
// (the lock) or ctx ends (nil).
func acquireConnectionLock(ctx context.Context, path string, interval time.Duration,
	acquire func(string) (lock.Lock, error), warned *bool, log zerolog.Logger,
) lock.Lock {
	for {
		lk, err := acquire(path)
		if err == nil {
			return lk
		}
		if !*warned {
			*warned = true
			if errors.Is(err, lock.ErrHeld) {
				log.Warn().Msg("another warded instance owns the WhatsApp connection; serving stored messages " +
					"read-only and taking over when it exits")
			} else {
				log.Warn().Err(err).Msg("cannot take the instance lock; serving stored messages read-only and retrying")
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// lazyClient is a wa.Client that is not connected until ownConnection
// publishes the real client. The MCP server treats it as disconnected
// (read tools only) until then.
type lazyClient struct {
	mu sync.RWMutex
	c  wa.Client
}

var errNoConnection = errors.New("this warded instance does not own the WhatsApp connection")

func (l *lazyClient) set(c wa.Client) {
	l.mu.Lock()
	l.c = c
	l.mu.Unlock()
}

func (l *lazyClient) get() wa.Client {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.c
}

func (l *lazyClient) closeClient() {
	l.mu.Lock()
	c := l.c
	l.c = nil
	l.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

func (l *lazyClient) IsPaired() bool {
	c := l.get()
	return c != nil && c.IsPaired()
}

func (l *lazyClient) Pair(context.Context, func(string)) error { return errNoConnection }

func (l *lazyClient) Connect(ctx context.Context) error {
	if c := l.get(); c != nil {
		return c.Connect(ctx)
	}
	return errNoConnection
}

func (l *lazyClient) Connected() bool {
	c := l.get()
	return c != nil && c.Connected()
}

func (l *lazyClient) Resolve(ctx context.Context, chatOrPhone string) (wa.Recipient, error) {
	if c := l.get(); c != nil {
		return c.Resolve(ctx, chatOrPhone)
	}
	return wa.Recipient{}, errNoConnection
}

func (l *lazyClient) Send(ctx context.Context, d confirm.ConfirmedDraft) (string, error) {
	if c := l.get(); c != nil {
		return c.Send(ctx, d)
	}
	return "", errNoConnection
}

func (l *lazyClient) Logout(context.Context) error { return errNoConnection }

func (l *lazyClient) Close() {}

// connectWA returns a connected client, or nil (read-only) on any problem.
// cutoff is the retention cutoff applied to ingested messages.
func connectWA(ctx context.Context, e *env, cfg config, cutoff func() time.Time, log zerolog.Logger) wa.Client {
	client, err := wa.New(ctx, e.st, log, cfg.DeviceName)
	if err != nil {
		log.Error().Err(err).Msg("cannot initialise WhatsApp client; serving stored messages read-only")
		return nil
	}
	if rs, ok := client.(wa.RetentionSetter); ok {
		rs.SetRetention(cutoff)
	}
	if !client.IsPaired() {
		log.Warn().Msg("not paired with WhatsApp; run 'warded setup' in a terminal. Serving stored messages read-only")
		client.Close()
		return nil
	}
	if err := client.Connect(ctx); err != nil {
		log.Error().Err(err).Msg("cannot connect to WhatsApp; serving stored messages read-only")
		client.Close()
		return nil
	}
	return client
}

// retentionState tracks the retention policy for the purge loop and for
// ingestion.
type retentionState struct {
	mu       sync.Mutex
	applied  int // retention days of the last purge (0: keeps everything or none yet)
	cutoff   time.Time
	cachedAt time.Time
	kick     chan struct{}
}

func newRetention() *retentionState { return &retentionState{kick: make(chan struct{}, 1)} }

// observe is called with the retention of each policy a tool call loads:
// one shorter than the last applied triggers a purge now.
func (r *retentionState) observe(days int) {
	r.mu.Lock()
	shorter := days > 0 && (r.applied == 0 || days < r.applied)
	r.mu.Unlock()
	if shorter {
		select {
		case r.kick <- struct{}{}:
		default:
		}
	}
}

func (r *retentionState) setApplied(days int) {
	r.mu.Lock()
	r.applied = days
	r.mu.Unlock()
}

// retentionCacheTTL bounds how stale the ingestion cutoff may be.
const retentionCacheTTL = time.Minute

// cutoffFunc returns the ingestion cutoff (zero: keep everything), read
// from the policy at most once per retentionCacheTTL. When the policy
// cannot be read, messages are kept (the read tools still filter them).
func (r *retentionState) cutoffFunc(ctx context.Context, load func(context.Context) (policy.Policy, error)) func() time.Time {
	return func() time.Time {
		now := time.Now()
		r.mu.Lock()
		defer r.mu.Unlock()
		if now.Sub(r.cachedAt) < retentionCacheTTL {
			return r.cutoff
		}
		r.cutoff = time.Time{}
		if pol, err := load(ctx); err == nil && pol.RetentionDays > 0 {
			r.cutoff = now.Add(-time.Duration(pol.RetentionDays) * policy.Day)
		}
		r.cachedAt = now
		return r.cutoff
	}
}

// retentionLoop purges old messages at start, then daily and whenever a
// tool call sees a shorter retention than the last one applied.
func retentionLoop(ctx context.Context, e *env, policyFn func(context.Context) (policy.Policy, error), r *retentionState, log zerolog.Logger) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		purgeOld(ctx, e, policyFn, r, log)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.kick:
		}
	}
}

func purgeOld(ctx context.Context, e *env, policyFn func(context.Context) (policy.Policy, error), r *retentionState, log zerolog.Logger) {
	pol, err := policyFn(ctx)
	if err != nil {
		log.Warn().Err(err).Msg("cannot load policy for retention purge")
		return
	}
	if pol.RetentionDays <= 0 {
		r.setApplied(0)
		return
	}
	cutoff := time.Now().Add(-time.Duration(pol.RetentionDays) * policy.Day)
	n, err := e.st.PurgeOlderThan(ctx, cutoff)
	if err != nil {
		log.Warn().Err(err).Msg("retention purge failed")
		return
	}
	r.setApplied(pol.RetentionDays)
	if n > 0 {
		log.Info().Int64("deleted", n).Msg(fmt.Sprintf("retention: purged messages older than %d days", pol.RetentionDays))
	}
	// Decision records and send salts follow the same retention, once
	// per-agent permissions were set up (never on a database without
	// them: off mode is unchanged).
	if on, err := authstore.Enabled(ctx, e.st.DB); err == nil && on {
		if err := authstore.PruneRecords(ctx, e.st.DB, cutoff.Unix()); err != nil {
			log.Warn().Err(err).Msg("retention purge of decision records failed")
		}
	}
}
