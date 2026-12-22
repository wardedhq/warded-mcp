// SPDX-License-Identifier: GPL-3.0-or-later

package ownerkey

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/wardedhq/warded-mcp/internal/authstore"
	"github.com/wardedhq/warded-mcp/internal/keystore"
	"github.com/wardedhq/warded-mcp/internal/ownerkey/recovery"
	"github.com/wardedhq/warded/protocol/agreement"
	"github.com/wardedhq/warded/protocol/authority"
	"github.com/wardedhq/warded/protocol/canonical"
	"github.com/wardedhq/warded/protocol/identity"
	"github.com/wardedhq/warded/protocol/keylog"
)

// A did:warded owner held here (owner mode "warded"). Its current op key
// is in the owner item (version 2), its rotation keys are recovery codes
// that never stay on the computer, and every key event committed here is
// an entry of the signing log (authstore.LogKeyEvent), so that the
// keychain head anchors the owner's key events as it anchors its
// statements. A ceremony writes the next op key to a candidate item
// before anything is signed with recovery codes, and a rotation stores
// its complete payload (authstore.SettingPendingRotation) before any
// rotation key signs it: a crash never leaves two rotations of one state.

// Limits of a did:warded owner held here (gateway profile).
const (
	// MaxOwnerEvents is the most key events of the owner: a rotation that
	// would reach it is refused. Half of the 256 of a bundle stays for the
	// counterparties of an agreement.
	MaxOwnerEvents = 128
	// WarnOwnerEvents is where `warded status` starts warning.
	WarnOwnerEvents = 96
	// MaxKELBytes is the most bytes of the owner's key event log (every
	// request bundle carries it): a rotation that would exceed it is
	// refused until key event logs can be compacted.
	MaxKELBytes = 512 << 10
	// WarnKELBytes is where `warded status` and the ceremonies warn.
	WarnKELBytes = 256 << 10
	// MaxCodes is the most recovery codes of a state (RFC-0002: 1–8
	// digests).
	MaxCodes = keylog.MaxDigests
	// NonceSize is the size of the nonce of every key event built here.
	NonceSize = 16
)

// Errors of a did:warded owner held here: stable identifiers of the
// gateway's commands, not protocol codes. Each message says that nothing
// was signed and what to run next.
var (
	// ErrOwnerItem: the owner item is not a version 2 item of the pinned
	// owner (W2).
	ErrOwnerItem = errors.New("the owner identity in your keychain is not this gateway's owner; nothing was signed")
	// ErrOwnerKEL: the owner's key events are not a valid, unforked,
	// living log (W4); see KELError.
	ErrOwnerKEL = errors.New("the key events of your owner identity do not check")
	// ErrKeyNotCurrent: the op key in the item is not the current key of
	// the identity (W5).
	ErrKeyNotCurrent = errors.New("the key in your keychain is not the current key of your identity (keychain " +
		"restored from a backup, or the identity was rotated elsewhere); nothing was signed; recover with " +
		"`warded owner recover`")
	// ErrRotationPending: a rotation is prepared and not committed (W6).
	ErrRotationPending = errors.New("a rotation of your owner identity is prepared and not finished; nothing was " +
		"signed. Finish it with `warded owner rotate`, or discard it with `warded owner rotate --abandon`")
	// ErrKELFull: the owner has MaxOwnerEvents key events, or its key
	// event log would exceed MaxKELBytes.
	ErrKELFull = errors.New("your owner identity has reached the most key events this version keeps")
	// ErrCodeNotCurrent: a recovery code is not a rotation key of the
	// current state (K3, K5).
	ErrCodeNotCurrent = errors.New("this code does not belong to the current state of your identity")
	// ErrCodeRepeated: the same code was entered twice (K4).
	ErrCodeRepeated = errors.New("this recovery code was already entered")
	// ErrTooFewCodes: fewer than m valid codes after n + 2 attempts.
	ErrTooFewCodes = errors.New("not enough valid recovery codes were entered; nothing was signed")
	// ErrTypeBack: a new code was not typed back correctly in 3 attempts.
	ErrTypeBack = errors.New("a new recovery code was not typed back correctly; nothing was changed")
	// ErrSealLimit: a rotation would seal more than keylog.MaxSeals
	// statements.
	ErrSealLimit = errors.New("the rotation would seal more statements than a key event holds; nothing was signed")
	// ErrSelfCheck: an event built here does not check (a bug); see
	// SelfCheckError.
	ErrSelfCheck = errors.New("the key event built here does not check")
	// ErrLogCopy: an off-host copy of the signing log does not check
	// (L1–L3).
	ErrLogCopy = errors.New("the copy of the owner signing log does not check")
)

// KELError is ErrOwnerKEL with the protocol code of the owner's key event
// log and its report.
type KELError struct {
	Code   string // the protocol code, "" when the log is VALID but forked or terminal
	Report keylog.IdentityReport
	Source KELSource
	// Pending: a rotation is prepared, and cannot be finished any more.
	Pending bool
}

// recordedFork is the error of an item that records a fork (Item.Forked).
func recordedFork(source KELSource) error {
	return &KELError{Code: keylog.EKELDuplicity, Report: keylog.IdentityReport{Compromised: []string{}}, Source: source}
}

// RecordedFork returns why nothing is signed with the owner, of which snap
// is the database, when its item records a fork; nil when it does not.
func (o *Owner) RecordedFork(snap *authstore.Snapshot) error {
	switch {
	case !o.item.Forked:
		return nil
	case snap.Owner() != o.issuer || snap.OwnerMode() != authstore.OwnerModeWarded || o.checkLog(snap) != nil:
		return recordedFork(KELRecordedKept)
	}
	return recordedFork(KELRecorded)
}

// KELSource says which key events a KELError is about.
type KELSource int

const (
	// KELHeld: the key events this gateway holds and signs under.
	KELHeld KELSource = iota
	// KELMerged: those it holds together with those of a file. Nothing of
	// the file was stored, so the gateway still signs on its own branch.
	KELMerged
	// KELGiven: those of a file, on an install that has no owner.
	KELGiven
	// KELKept: those of an identity kept in the keychain by a reset.
	KELKept
	// KELExternal: those of an owner whose key is held elsewhere.
	KELExternal
	// KELFileFork: those it holds together with owner-kel.json, which
	// signing commands check: nothing is signed while the file is there.
	KELFileFork
	// KELRecorded: the keychain records a fork (Item.Forked) that the key
	// events known here do not show any more.
	KELRecorded
	// KELRecordedKept is KELRecorded where the identity cannot be moved from:
	// this install has no database of it, or an older one.
	KELRecordedKept
)

// errRecorded is the start of the messages of KELRecorded.
const errRecorded = "your keychain records that the key events of your owner identity fork (someone holds enough recovery " +
	"codes of an earlier state), and the files of this computer do not show it any more (they were probably restored " +
	"from a backup). Nothing was signed: this identity cannot be used any more. "

func (e *KELError) Error() string {
	switch {
	case e.Source == KELRecorded:
		return errRecorded + "Move to a new identity (`warded owner migrate --from-warded`)"
	case e.Source == KELRecordedKept:
		return errRecorded + "Remove it (`warded reset --forget-owner`), then create a new one (`warded owner init --warded`)"
	case e.Report.Fork != nil || e.Code == keylog.EKELDuplicity:
		f := int64(-1)
		if e.Report.Fork != nil {
			f = *e.Report.Fork
		}
		two := fmt.Sprintf("your identity has two rotations at sequence %d; someone holds enough recovery codes of an "+
			"earlier state", f)
		switch e.Source {
		case KELMerged:
			return two + ". Nothing was signed and nothing was changed: this computer keeps the key events it held and " +
				"still signs with them, but no verifier that has both rotations accepts what it signs. Move to a new " +
				"identity (`warded owner migrate --from-warded`)"
		case KELGiven:
			return two + ". Nothing was signed: this identity cannot be recovered any more. Create a new one (`warded " +
				"owner init --warded`)"
		case KELKept:
			return two + ". Nothing was signed: the identity kept in your keychain cannot be used any more. Remove it (`warded " +
				"reset --forget-owner`), then create a new one (`warded owner init --warded`)"
		case KELExternal:
			return two + ". Nothing was signed: this identity cannot be recovered any more. Make a new one the owner of this " +
				"gateway (`warded owner init --warded --replace`)"
		case KELFileFork:
			if e.Pending {
				return two + ". Nothing was signed: the owner-kel.json of this computer shows the other rotation. Discard the " +
					"prepared rotation (`warded owner rotate --abandon`), then move to a new identity (`warded owner migrate " +
					"--from-warded`)"
			}
			return two + ". Nothing was signed: the owner-kel.json of this computer shows the other rotation. Move to a new " +
				"identity (`warded owner migrate --from-warded`)"
		}
		if e.Pending {
			return two + "; nothing can be signed with it any more, the prepared rotation included: discard it (`warded " +
				"owner rotate --abandon`), then move to a new identity (`warded owner migrate --from-warded`)"
		}
		return two + "; nothing can be signed with it any more: move to a new identity (`warded owner migrate " +
			"--from-warded`)"
	case e.Report.Terminal != nil && *e.Report.Terminal:
		return "your identity was abandoned (terminal rotation); nothing can be signed with it any more"
	case e.Code != "":
		return fmt.Sprintf("the key events of your owner identity do not check (%s); nothing was signed", e.Code)
	}
	return "the key events of your owner identity do not check; nothing was signed"
}

// Is makes errors.Is(err, ErrOwnerKEL) true.
func (e *KELError) Is(target error) bool { return target == ErrOwnerKEL }

// SelfCheckError is ErrSelfCheck with the failing step (S1–S6) and the
// protocol code.
type SelfCheckError struct {
	Step, Code string
}

func (e *SelfCheckError) Error() string {
	return fmt.Sprintf("internal error: the key event built here does not check (step %s, %s); nothing was released",
		e.Step, e.Code)
}

// Is makes errors.Is(err, ErrSelfCheck) true.
func (e *SelfCheckError) Is(target error) bool { return target == ErrSelfCheck }

// Event is one key event envelope, with the members of its payload the
// gateway uses.
type Event struct {
	ID          string // event_id
	Kind        string
	Sequence    int64
	Prev        string
	Nonce       string // as written (b64url)
	Key         string // "" for a terminal rotation
	Threshold   int64
	Digests     []string
	Compromised []string
	Seals       []string
	Payload     canonical.Value
	Envelope    canonical.Value
	Bytes       []byte // canonical envelope
	Signers     []string
}

// ParseEvent reads a key event envelope.
func ParseEvent(b []byte) (Event, error) {
	v, err := canonical.Parse(b)
	if err != nil {
		return Event{}, err
	}
	return eventOf(v)
}

// PayloadEvent reads a key event payload (a prepared rotation).
func PayloadEvent(b []byte) (Event, error) {
	p, err := canonical.Parse(b)
	if err != nil {
		return Event{}, err
	}
	if p.Kind != canonical.KindObject {
		return Event{}, errors.New("ownerkey: not a key event payload")
	}
	return payloadEvent(p), nil
}

func payloadEvent(p canonical.Value) Event {
	e := Event{ID: keylog.EventID(p), Kind: str(p, "kind"), Sequence: num(p, "sequence"), Prev: str(p, "prev"),
		Nonce: str(p, "nonce"), Key: str(p, "key"), Compromised: strs(p, "compromised"), Seals: strs(p, "seals"),
		Payload: p}
	if n, ok := p.Get("next"); ok {
		e.Threshold, e.Digests = num(n, "threshold"), strs(n, "digests")
	}
	return e
}

// ParseKELFile returns the envelopes of a key event log file
// ({"type": "warded.key-event-log", "key_events": [...]}).
func ParseKELFile(data []byte) ([][]byte, error) {
	v, err := canonical.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("not a key event log: %w", err)
	}
	evs, ok := v.Get("key_events")
	if str(v, "type") != keylog.TypeLog || !ok || evs.Kind != canonical.KindArray {
		return nil, errors.New("not a key event log (type warded.key-event-log)")
	}
	out := make([][]byte, 0, len(evs.Elems))
	for _, e := range evs.Elems {
		out = append(out, canonical.Encode(e))
	}
	return out, nil
}

func eventOf(env canonical.Value) (Event, error) {
	p, ok := env.Get("payload")
	if !ok || p.Kind != canonical.KindObject {
		return Event{}, errors.New("ownerkey: not a key event envelope")
	}
	e := payloadEvent(p)
	e.Envelope, e.Bytes = env, canonical.Encode(env)
	if sigs, ok := env.Get("signatures"); ok {
		for _, s := range sigs.Elems {
			e.Signers = append(e.Signers, str(s, "key"))
		}
	}
	return e, nil
}

func str(v canonical.Value, name string) string {
	m, ok := v.Get(name)
	if !ok || m.Kind != canonical.KindString {
		return ""
	}
	return m.Str
}

func num(v canonical.Value, name string) int64 {
	m, ok := v.Get(name)
	if !ok || m.Kind != canonical.KindNumber {
		return 0
	}
	return m.Int
}

func strs(v canonical.Value, name string) []string {
	m, ok := v.Get(name)
	if !ok || m.Kind != canonical.KindArray {
		return nil
	}
	out := make([]string, 0, len(m.Elems))
	for _, e := range m.Elems {
		if e.Kind == canonical.KindString {
			out = append(out, e.Str)
		}
	}
	return out
}

// KEL is the key event log of a did:warded identity as held here, with its
// verification (RFC-0002 §8).
type KEL struct {
	X      string
	Events []Event // ascending sequence, then event_id
	Result keylog.Result
	Report keylog.IdentityReport
	State  *keylog.State // nil when the log is INVALID
	Bytes  []byte        // canonical {"type": "warded.key-event-log", "key_events": [...]}
	// Omitted is how many events were left out when logs were merged,
	// because a log holds at most keylog.MaxEvents (see ForkProof).
	Omitted int
}

// NewKEL verifies the key events envs (envelopes) of identity x.
func NewKEL(x string, envs [][]byte) (*KEL, error) {
	k := &KEL{X: x}
	for _, b := range envs {
		e, err := ParseEvent(b)
		if err != nil {
			return nil, fmt.Errorf("ownerkey: a key event of %s cannot be read: %w", x, err)
		}
		k.Events = append(k.Events, e)
	}
	slices.SortFunc(k.Events, func(a, b Event) int { return cmp.Or(cmp.Compare(a.Sequence, b.Sequence), cmp.Compare(a.ID, b.ID)) })
	vals := make([]canonical.Value, len(k.Events))
	for i, e := range k.Events {
		vals[i] = e.Envelope
	}
	k.Bytes = canonical.Encode(keylog.Log(vals...))
	k.Result = keylog.VerifyKeyEvents(k.Bytes)
	if k.Result.Verdict != keylog.Invalid {
		k.State = keylog.Check(vals)
		k.Report = k.State.Report(x)
	} else {
		k.Report = keylog.IdentityReport{Identity: x, Compromised: []string{}}
	}
	return k, nil
}

// ForkProof returns the events of envs, envelopes of the identity x, that a
// log can hold when they are more than keylog.MaxEvents and fork: the first n,
// which this computer holds, and the proof of the fork, that is the events up
// to the first state that several rotations continue, and those rotations. It
// returns nil when envs show no such fork.
//
// It only selects: NewKEL verifies what it returns. An owner of this install
// has at most MaxOwnerEvents events until a fork is held, so that there is
// room for the proof.
func ForkProof(envs [][]byte, n int) [][]byte {
	evs := make([]Event, 0, len(envs))
	byID, held := map[string]Event{}, map[string]bool{}
	children := map[string][]Event{}
	for i, b := range envs {
		ev, err := ParseEvent(b)
		if err != nil {
			return nil
		}
		evs = append(evs, ev)
		byID[ev.ID], held[ev.ID] = ev, i < n
		if ev.Prev != "" {
			children[ev.Prev] = append(children[ev.Prev], ev)
		}
	}
	fork := ""
	for prev, c := range children {
		p, ok := byID[prev]
		if ok && len(c) > 1 && (fork == "" || p.Sequence < byID[fork].Sequence || p.Sequence == byID[fork].Sequence && prev < fork) {
			fork = prev
		}
	}
	if fork == "" {
		return nil
	}
	keep := map[string]bool{}
	for ev, ok := byID[fork]; ok && !keep[ev.ID]; ev, ok = byID[ev.Prev] {
		keep[ev.ID] = true
	}
	size := 0
	for _, ev := range evs {
		if held[ev.ID] || keep[ev.ID] {
			keep[ev.ID] = true
			size++
		}
	}
	for _, ev := range children[fork] { // the branches held here are in already
		if !keep[ev.ID] && size < keylog.MaxEvents {
			keep[ev.ID] = true
			size++
		}
	}
	var out [][]byte
	for _, ev := range evs {
		if keep[ev.ID] {
			out = append(out, ev.Bytes)
		}
	}
	return out
}

// HeldKEL returns the key event log of x held in snap.
func HeldKEL(snap *authstore.Snapshot, x string) (*KEL, error) {
	var envs [][]byte
	for _, k := range snap.KeyEventsOf(x) {
		envs = append(envs, k.Bytes)
	}
	return NewKEL(x, envs)
}

// Code returns the protocol code of the verification, "" for none.
func (k *KEL) Code() string {
	if k.Result.Error == nil {
		return ""
	}
	return *k.Result.Error
}

// Check is W4: the log is VALID, holds exactly the identity x with no fork,
// and its tip is not terminal. Otherwise a *KELError.
func (k *KEL) Check() error {
	r := k.Report
	if k.Result.Verdict != keylog.Valid || len(k.Result.Identities) != 1 || k.Result.Identities[0].Identity != k.X ||
		r.Tip == nil || r.Fork != nil || r.Terminal == nil || *r.Terminal {
		return &KELError{Code: k.Code(), Report: r}
	}
	return nil
}

// Tip returns the tip event (call after Check).
func (k *KEL) Tip() Event {
	if k.Report.Tip != nil {
		for _, e := range k.Events {
			if e.ID == *k.Report.Tip {
				return e
			}
		}
	}
	if len(k.Events) == 0 {
		return Event{}
	}
	return k.Events[len(k.Events)-1]
}

// Current returns Current(X), the key of the tip ("" when there is none).
func (k *KEL) Current() string { return k.Tip().Key }

// Declarable returns the op keys a hard rotation from the tip declares
// compromised (RFC-0002 §5.4, K9 clause 3: keys of Anc(R) only): the
// current key, then the other op keys of the chain that are not declared
// yet, newest first, at most keylog.MaxCompromised, sorted ascending; and
// the remainder, left for the next hard rotation.
func (k *KEL) Declarable() (declared, remainder []string) {
	done := map[string]bool{}
	for _, c := range k.Report.Compromised {
		done[c] = true
	}
	newest := map[string]int64{}
	for _, e := range k.Events {
		if e.Key != "" && !done[e.Key] {
			newest[e.Key] = max(newest[e.Key], e.Sequence)
		}
	}
	cur := k.Current()
	var keys []string
	for key := range newest {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b string) int {
		switch {
		case a == cur:
			return -1
		case b == cur:
			return 1
		}
		return cmp.Or(cmp.Compare(newest[b], newest[a]), cmp.Compare(a, b))
	})
	if len(keys) > keylog.MaxCompromised {
		keys, remainder = keys[:keylog.MaxCompromised], keys[keylog.MaxCompromised:]
	}
	slices.Sort(keys)
	return keys, remainder
}

// CodeKey checks one entered code against the tip P (K2, K3, K5): its key's
// next-key digest must be one of P's, and it must not be the key of any
// event of the chain. It returns the code's did:key.
func (k *KEL) CodeKey(s recovery.Secret) (string, error) {
	key := s.DIDKey()
	tip := k.Tip()
	if !slices.Contains(tip.Digests, keylog.NextDigest(key, tip.Nonce)) {
		return "", ErrCodeNotCurrent
	}
	for _, e := range k.Events {
		if e.Key == key {
			return "", ErrCodeNotCurrent
		}
	}
	return key, nil
}

// SizeWith returns the size of the key event log with one more event whose
// payload is p, signed by keys (exact: signature values have a fixed
// length).
func (k *KEL) SizeWith(p canonical.Value, keys []string) int {
	sigs := make([]keylog.Signature, len(keys))
	for i, key := range slices.Sorted(slices.Values(keys)) {
		sigs[i] = keylog.Signature{Alg: keylog.AlgEd25519, Key: key, Value: strings.Repeat("A", 86)}
	}
	n := len(canonical.Encode(keylog.Envelope(p, sigs...)))
	if len(k.Events) > 0 {
		n++ // the comma
	}
	return len(k.Bytes) + n
}

// State is the next state of an identity being made here: its op key and
// the recovery codes whose keys its event commits to.
type State struct {
	Seed  []byte            // the op key's seed
	Codes []recovery.Secret // n codes
	M     int64             // the threshold
}

// NewState generates a state of n codes with threshold m. seed, when not
// nil, is kept as the op key (a rotation that keeps the key); otherwise a
// fresh op key is read from r.
func NewState(r io.Reader, n, m int, seed []byte) (*State, error) {
	if n < 1 || n > MaxCodes || m < 1 || m > n {
		return nil, fmt.Errorf("ownerkey: invalid threshold %d of %d", m, n)
	}
	st := &State{M: int64(m)}
	if seed != nil {
		st.Seed = bytes.Clone(seed)
	} else {
		st.Seed = make([]byte, ed25519.SeedSize)
		if _, err := io.ReadFull(r, st.Seed); err != nil {
			return nil, fmt.Errorf("ownerkey: random: %w", err)
		}
	}
	for range n {
		c, err := recovery.New(r)
		if err != nil {
			return nil, err
		}
		st.Codes = append(st.Codes, c)
	}
	return st, nil
}

// KeepKeyState is NewState for a rotation that keeps the owner's op key
// (`owner rotate --keep-key`): only the recovery codes change.
func (o *Owner) KeepKeyState(r io.Reader, n, m int) (*State, error) {
	return NewState(r, n, m, o.item.Seed)
}

// Key returns the did:key of the state's op key.
func (st *State) Key() string {
	return identity.EncodeDIDKey(ed25519.NewKeyFromSeed(st.Seed).Public().(ed25519.PublicKey))
}

// Clear zeroes the state's secrets (best effort).
func (st *State) Clear() {
	if st == nil {
		return
	}
	clear(st.Seed)
	recovery.Clear(st.Codes)
}

// next returns the commitment of the state's codes for an event whose
// nonce is nonce.
func (st *State) next(nonce []byte) *keylog.Next {
	keys := make([]string, len(st.Codes))
	for i, c := range st.Codes {
		keys[i] = c.DIDKey()
	}
	return keylog.Commit(nonce, st.M, keys...)
}

// Nonce returns a fresh nonce of a key event.
func Nonce(r io.Reader) ([]byte, error) {
	b := make([]byte, NonceSize)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("ownerkey: random: %w", err)
	}
	return b, nil
}

// InceptionPayload returns the inception payload of a new identity in
// state st (RFC-0002 §5.2): it commits to the rotation keys of st's codes,
// not to its own key.
func InceptionPayload(st *State, nonce []byte) canonical.Value {
	return keylog.Event{Kind: keylog.KindInception, Sequence: 0, Nonce: nonce, Key: st.Key(), Next: st.next(nonce)}.Value()
}

// RotationPayload returns the payload of a rotation of x from the tip
// parent to state st (RFC-0002 §5.3), declaring declared and sealing
// seals (both omitted when empty; sorted here).
func RotationPayload(x string, parent Event, st *State, nonce []byte, declared, seals []string) canonical.Value {
	ev := keylog.Event{Kind: keylog.KindRotation, Identity: x, Sequence: parent.Sequence + 1, Prev: parent.ID,
		Nonce: nonce, Key: st.Key(), Next: st.next(nonce)}
	if len(declared) > 0 {
		ev.Compromised = slices.Sorted(slices.Values(declared))
	}
	if len(seals) > 0 {
		ev.Seals = slices.Sorted(slices.Values(seals))
	}
	return ev.Value()
}

// SignInception signs an inception payload with its op key alone (K7).
func SignInception(payload canonical.Value, seed []byte) Signed {
	sk := ed25519.NewKeyFromSeed(seed)
	env := keylog.Sign(payload, sk)
	x := keylog.Identity(payload)
	return Signed{Kind: authstore.LogKeyEvent, ID: keylog.EventID(payload), Bytes: canonical.Encode(env), Identity: x}
}

// SignRotation signs a rotation payload of x with the entered recovery
// codes (exactly m revealed rotation keys of the parent) and the new op
// key, whose seed is seed (RFC-0002 §5.7: no other key). Under a rotation
// that keeps the key, seed is the current op key's.
func SignRotation(x string, payload canonical.Value, codes []recovery.Secret, seed []byte) Signed {
	sks := make([]ed25519.PrivateKey, 0, len(codes)+1)
	for _, c := range codes {
		sks = append(sks, c.PrivateKey())
	}
	sks = append(sks, ed25519.NewKeyFromSeed(seed))
	env := keylog.Sign(payload, sks...)
	for _, sk := range sks {
		clear(sk)
	}
	return Signed{Kind: authstore.LogKeyEvent, ID: keylog.EventID(payload), Bytes: canonical.Encode(env), Identity: x}
}

// Statement is a statement of the owner (a delegation or a status), read
// from the signing log or from an off-host copy of it.
type Statement struct {
	Kind     string // authstore.LogDelegation or authstore.LogStatus
	ID       string
	Issuer   string
	Key      string // signature.key
	Payload  canonical.Value
	Envelope canonical.Value
	Bytes    []byte
	NotAfter int64    // delegations: the end of validity (Unix seconds)
	Revoked  []string // statuses: the revoked list
}

// ParseStatement reads a signed delegation or status envelope.
func ParseStatement(kind string, b []byte) (Statement, bool) {
	env, err := canonical.Parse(b)
	if err != nil {
		return Statement{}, false
	}
	p, ok := env.Get("payload")
	sig, ok2 := env.Get("signature")
	if !ok || !ok2 {
		return Statement{}, false
	}
	s := Statement{Kind: kind, Issuer: str(p, "issuer"), Key: str(sig, "key"), Payload: p, Envelope: env,
		Bytes: canonical.Encode(env)}
	switch kind {
	case authstore.LogDelegation:
		s.ID = authority.DelegationID(p)
		if v, ok := p.Get("validity"); ok {
			s.NotAfter = unix(str(v, "not_after"))
		}
	case authstore.LogStatus:
		s.ID = authority.StatusID(p)
		s.Revoked = strs(p, "revoked")
	default:
		return Statement{}, false
	}
	return s, true
}

// Tag returns the signature tag of the statement.
func (s Statement) Tag() string {
	if s.Kind == authstore.LogStatus {
		return authority.TagRevocationStatus
	}
	return authority.TagDelegation
}

// Seal returns the statement's seal (RFC-0002 §5.5).
func (s Statement) Seal() string { return keylog.Seal(s.Tag(), s.Payload) }

// Verify checks the statement's signature under its signature.key.
func (s Statement) Verify() bool {
	pub, err := identity.ValidateDIDKey(s.Key)
	if err != nil {
		return false
	}
	sig, ok := s.Envelope.Get("signature")
	if !ok {
		return false
	}
	return identity.VerifySignature(pub, agreement.SigningInput(s.Tag(), s.Payload), str(sig, "value")) == nil
}

// LogStatements returns the delegations and statuses of the signing log of
// snap whose objects are still held, in log order.
func LogStatements(snap *authstore.Snapshot) []Statement {
	objs := map[string][]byte{}
	for _, d := range snap.Delegations {
		objs[d.ID] = d.Bytes
	}
	for _, s := range snap.Statuses {
		objs[s.ID] = s.Bytes
	}
	var out []Statement
	for _, e := range snap.Log {
		if e.Kind != authstore.LogDelegation && e.Kind != authstore.LogStatus {
			continue
		}
		if b, ok := objs[e.ObjectID]; ok {
			if s, ok := ParseStatement(e.Kind, b); ok && s.ID == e.ObjectID {
				out = append(out, s)
			}
		}
	}
	return out
}

// SelectSeals is the seal selection of a rotation of x that declares
// declared (deterministic): from the source statements src (the local
// signing log, or the confirmed part of an off-host copy),
//   - every unexpired delegation of x signed by a declared key that is not
//     revoked here, so that it keeps counting (ok(sealed));
//   - every status of x signed by a declared key that revokes an
//     unexpired delegation (held, or in src) signed by another key, so
//     that the revocation keeps applying for whoever holds the new key
//     events.
//
// Active lists are not sealed: the renewal signed by the new key restores
// freshness. It returns the sorted seals and the statements sealed, or
// ErrSealLimit.
func SelectSeals(x string, declared []string, src []Statement, held map[string]Statement, revokedHere func(string) bool,
	now int64) ([]string, []Statement, error) {
	dec := map[string]bool{}
	for _, k := range declared {
		dec[k] = true
	}
	delegations := map[string]Statement{}
	for id, d := range held {
		delegations[id] = d
	}
	for _, s := range src {
		if s.Kind == authstore.LogDelegation {
			delegations[s.ID] = s
		}
	}
	seals := map[string]bool{}
	var sealed []Statement
	add := func(s Statement) {
		if v := s.Seal(); !seals[v] {
			seals[v] = true
			sealed = append(sealed, s)
		}
	}
	for _, s := range src {
		if s.Kind == authstore.LogDelegation && s.Issuer == x && dec[s.Key] && s.NotAfter >= now && !revokedHere(s.ID) {
			add(s)
		}
	}
	for _, s := range src {
		if s.Kind != authstore.LogStatus || s.Issuer != x || !dec[s.Key] {
			continue
		}
		for _, id := range s.Revoked {
			if d, ok := delegations[id]; ok && d.NotAfter >= now && d.Key != s.Key {
				add(s)
				break
			}
		}
	}
	out := make([]string, 0, len(seals))
	for v := range seals {
		out = append(out, v)
	}
	slices.Sort(out)
	if len(out) > keylog.MaxSeals {
		return nil, nil, ErrSealLimit
	}
	return out, sealed, nil
}

// SelfCheck checks the key event e built here before it is persisted or
// released (S1–S6): the held events of x with e verify VALID (S1); e is
// the tip at sequence seq, not terminal, with no fork (S2); the declared
// keys are those held before plus e's (S3); e's key is current (S4);
// every sealed statement is ok(sealed) (S5); an inception is the identity
// x (S6). It returns the new log, or a *SelfCheckError.
func SelfCheck(x string, held [][]byte, e Signed, seq int64, sealed []Statement) (*KEL, error) {
	ev, err := ParseEvent(e.Bytes)
	if err != nil {
		return nil, &SelfCheckError{Step: "S1", Code: "unreadable"}
	}
	if ev.Kind == keylog.KindInception && keylog.Identity(ev.Payload) != x { // S6
		return nil, &SelfCheckError{Step: "S6", Code: "identity"}
	}
	before, err := NewKEL(x, held)
	if err != nil {
		return nil, &SelfCheckError{Step: "S1", Code: "unreadable"}
	}
	k, err := NewKEL(x, append(slices.Clone(held), e.Bytes))
	if err != nil || k.Result.Verdict != keylog.Valid { // S1
		code := "unreadable"
		if k != nil {
			code = k.Result.Verdict + " " + k.Code()
		}
		return nil, &SelfCheckError{Step: "S1", Code: code}
	}
	r := k.Report
	if r.Tip == nil || *r.Tip != ev.ID || r.Sequence == nil || *r.Sequence != seq || r.Terminal == nil || *r.Terminal ||
		r.Fork != nil || len(k.Result.Identities) != 1 { // S2
		return nil, &SelfCheckError{Step: "S2", Code: "tip"}
	}
	want := slices.Clone(before.Report.Compromised)
	for _, c := range ev.Compromised {
		if !slices.Contains(want, c) {
			want = append(want, c)
		}
	}
	slices.Sort(want)
	if !slices.Equal(want, r.Compromised) { // S3
		return nil, &SelfCheckError{Step: "S3", Code: "compromised"}
	}
	if j := k.State.KeyState(x, ev.Key, func() string { return "" }); j.Basis != keylog.BasisCurrent { // S4
		return nil, &SelfCheckError{Step: "S4", Code: j.Code}
	}
	for _, s := range sealed { // S5
		if j := k.State.KeyState(x, s.Key, s.Seal); j.Basis != keylog.BasisSealed {
			return nil, &SelfCheckError{Step: "S5", Code: cmp.Or(j.Code, j.Basis)}
		}
	}
	return k, nil
}

// statusCounts returns whether a held status of the owner counts in full
// (PendingRevoked): always for a did:key owner; for a did:warded owner,
// when KeyState judges its key ok against the held key events.
func (o *Owner) statusCounts(snap *authstore.Snapshot) func([]byte) bool {
	if !o.Warded() {
		return func([]byte) bool { return true }
	}
	k := o.kel
	if k == nil {
		var err error
		if k, err = HeldKEL(snap, o.issuer); err != nil {
			return func([]byte) bool { return false }
		}
	}
	if k.State == nil || k.State.Code != "" {
		return func([]byte) bool { return false }
	}
	return func(b []byte) bool {
		s, ok := ParseStatement(authstore.LogStatus, b)
		if !ok {
			return false
		}
		return k.State.KeyState(o.issuer, s.Key, s.Seal).Code == ""
	}
}

// CheckWarded is the preflight W2–W5 of a did:warded owner o before it
// signs: the item is a version 2 item of the pinned owner (W2), and records
// no fork (KELError, before anything that names another way out); the key
// events hold the one the item records (ErrLogBehind), and the signing log
// is at or ahead of the item's head, which is moved forward (W3, Sync); the
// owner's key events are VALID, unforked and living (W4); the item's op key
// is the current key (W5). It returns the owner's key event log.
//
// Key events later than the one the item records, with the same current key,
// are a rotation that kept the key (the keychain was restored from a backup):
// the item records the last one from then on.
func CheckWarded(snap *authstore.Snapshot, o *Owner, now int64) (*KEL, error) {
	if !o.Warded() || o.issuer != snap.Owner() {
		return nil, ErrOwnerItem
	}
	if err := o.RecordedFork(snap); err != nil {
		return nil, err
	}
	k, err := HeldKEL(snap, o.issuer)
	if err != nil {
		return nil, &KELError{Code: "unreadable"}
	}
	if !o.item.EventIn(k) {
		return nil, ErrLogBehind
	}
	if err := o.Sync(snap, now); err != nil {
		return nil, err
	}
	if err := k.Check(); err != nil {
		return nil, err
	}
	if k.Current() != o.keyDID {
		return nil, ErrKeyNotCurrent
	}
	if tip := k.Tip(); tip.Sequence != int64(o.item.Sequence) {
		if err := o.RecordEvent(tip); err != nil {
			return nil, err
		}
		if err := o.save(); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// NewItemV2 returns a version 2 item of the identity x with op key seed,
// chained to the signing log at head and n, with the revoked entries rs. It
// records no key event: it is a candidate, whose event Promote records.
func NewItemV2(x string, seed, head []byte, n uint32, rs []RevokedID) (Item, error) {
	id, ok := IdentityBytes(x)
	if !ok || len(seed) != ed25519.SeedSize || len(head) != 32 {
		return Item{}, errors.New("ownerkey: invalid version 2 item")
	}
	return Item{Version: itemVersionV2, Seed: bytes.Clone(seed), Identity: id, LogHead: bytes.Clone(head), LogLen: n,
		Revoked: slices.Clone(rs)}, nil
}

// OpenItem decodes the item stored in ss (ErrNoOwner when there is none).
func OpenItem(ss keystore.SecretStore) (Item, error) {
	raw, err := ss.Load()
	if errors.Is(err, keystore.ErrNotFound) {
		return Item{}, ErrNoOwner
	}
	if err != nil {
		return Item{}, err
	}
	defer clear(raw)
	return Decode(raw)
}

// Load returns the owner of an item, signing with it and saving its head
// to ss.
func Load(ss keystore.SecretStore, it Item) *Owner {
	b, _ := it.Encode() // on an error, save refuses
	defer clear(b)
	return newOwner(ss, it, b)
}

// WriteItem stores in ss an item that holds a new key: it deletes the item
// that is there, if any, and creates another. Updating it in place would
// keep its access control list, which another program chose if it stored
// an item under this name first (while a ceremony shows its dialogs, say),
// and that program could then read the new key.
func WriteItem(ss keystore.SecretStore, it Item) error {
	b, err := it.Encode()
	if err != nil {
		return err
	}
	defer clear(b)
	if err := ss.Delete(); err != nil && !errors.Is(err, keystore.ErrNotFound) {
		return fmt.Errorf("ownerkey: replace: %w", err)
	}
	if err := ss.Create(b); err != nil {
		return fmt.Errorf("ownerkey: save: %w", err)
	}
	return nil
}

// Promote makes it, the item of a ceremony whose event ev is committed, the
// owner item in main, which destroys the previous key, then deletes the
// candidate in next. The new item records ev: the key and the event that
// makes it current are written together, so no crash leaves one without the
// other, and until then the item that is there records an event that the
// database holds too. The caller passes the item it checked: what next
// holds by now is not trusted. Running it again after a crash is harmless:
// the candidate goes last, so until then it still holds the key.
func Promote(main, next keystore.SecretStore, it Item, ev Event) (*Owner, error) {
	if it.version() != itemVersionV2 {
		return nil, ErrCorrupt
	}
	if ev.Key != KeyOf(it) {
		return nil, ErrKeyNotCurrent
	}
	it, err := it.withEvent(ev)
	if err != nil {
		return nil, err
	}
	if err := WriteItem(main, it); err != nil {
		return nil, err
	}
	if err := next.Delete(); err != nil && !errors.Is(err, keystore.ErrNotFound) {
		return nil, fmt.Errorf("ownerkey: delete the candidate: %w", err)
	}
	return Load(main, it), nil
}

// KeyOf returns the did:key of the op key of an item.
func KeyOf(it Item) string {
	return identity.EncodeDIDKey(ed25519.NewKeyFromSeed(it.Seed).Public().(ed25519.PublicKey))
}

// Reissue returns the delegation b (a signed root) issued again by issuer:
// the same audience, actions, roles, servers, resources, agreements,
// counterparties, commitments, delegate, end of validity and revocation,
// with a fresh nonce and notBefore (`owner migrate`, MG6).
func Reissue(b []byte, issuer string, nonce []byte, notBefore string) (authority.Delegation, error) {
	env, err := canonical.Parse(b)
	if err != nil {
		return authority.Delegation{}, err
	}
	p, ok := env.Get("payload")
	if !ok || str(p, "type") != authority.TypeDelegation || str(p, "parent") != "" {
		return authority.Delegation{}, errors.New("ownerkey: not a root delegation")
	}
	d := authority.Delegation{Issuer: issuer, Audience: str(p, "audience"), Nonce: bytes.Clone(nonce),
		Actions: strs(p, "actions"), Roles: strs(p, "roles"), Servers: strs(p, "servers"), Resources: strs(p, "resources"),
		Agreements: strs(p, "agreements"), Counterparties: strs(p, "counterparties"),
		CommitmentsNone: str(p, "commitments") == authority.CommitmentsNone, Delegate: num(p, "delegate"),
		NotBefore: notBefore}
	if v, ok := p.Get("validity"); ok {
		d.NotAfter = str(v, "not_after")
	}
	if r, ok := p.Get("revocation"); ok {
		d.Check, d.MaxAge = str(r, "check"), num(r, "max_age")
	}
	return d, nil
}
