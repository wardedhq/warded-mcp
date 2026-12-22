# Per-agent permissions: user guide

Per-agent permissions give each AI app that uses warded (an *agent*) its
own key and its own permissions: which chats it may read, which it may
message, and until when. You sign them from a terminal with a key that
never leaves your keychain, as [Warded](https://github.com/wardedhq/warded)
`warded/0.7` resource delegations. warded then checks a request signed by
the agent on every tool call, before anything else happens.

They are **off by default**. An install that never turns them on behaves,
and stores its data, exactly as before.

> An agent is a key: any program running as the same user can act within that agent's grants. Warded gives each agent least authority, expiry and revocation, not isolation from other software of the same user.

Per-agent permissions add to the read and write allowlists and to the
confirmation of every message; they replace none of them. A call must be
allowed by both the policy and the agent's permission, and every message
is still approved by you.

- [Quick start](#quick-start)
- [Modes](#modes)
- [The owner identity](#the-owner-identity)
- [A rotatable owner](#a-rotatable-owner)
- [Agents](#agents)
- [Granting permissions](#granting-permissions)
- [Agreements and consent](#agreements-and-consent)
- [Revoking](#revoking)
- [Renewal](#renewal)
- [Running an agent: the relay](#running-an-agent-the-relay)
- [What the model sees when a call is refused](#what-the-model-sees-when-a-call-is-refused)
- [DID-only mode](#did-only-mode)
- [warded status](#warded-status)
- [Reset and downgrade](#reset-and-downgrade)
- [Recovery](#recovery)

## Quick start

```sh
warded agent add assistant
warded agent grant assistant --read Bob --send Bob --for 1h
claude mcp add warded -- warded agent run assistant
```

1. `agent add` creates the agent's key in your keychain. The first time,
   it also creates your owner identity (below). It asks you to type a code
   shown in the terminal.
2. `agent grant` shows the permission in a system dialog, in plain words,
   and signs it once you approve. While the checks are off, it then offers
   to turn them on.
3. Your AI app starts `warded agent run assistant` instead of
   `warded serve`.

The chats can be named by JID (from `warded chats`), by phone number in
international format, or by the exact name of a chat in your local store.

## Modes

```sh
warded policy authority send require   # check every send_message
warded policy authority read require   # check list_chats, get_messages, search_messages
warded policy authority send preview   # check and record every send_message, refuse nothing
warded policy authority send off
warded policy authority read off
```

- `off` (the default): no per-agent check; any AI app started with
  `warded serve` works as before.
- `preview`: every checked call is checked exactly as `require` would
  check it, and the decision is recorded, but nothing is refused: the call
  runs as in `off`. See [Preview](#preview).
- `require`: every checked call must carry a request signed by an enrolled
  agent, under a permission you signed. Anything else is refused before
  any dialog. An AI app started with plain `warded serve` gets
  `E_REQ_MISSING`.

Leaving `require` (for `off` or for `preview`) widens what AI apps can
do: it must be approved in a system dialog. Every other change asks for a
code typed in the terminal: turning `require` on narrows what AI apps can
do, and `preview` refuses nothing before or after the change, which the
audit log records. `preview` to `require` is the same step as `off` to
`require`, with the same warning when no agent holds a permission; it
first prints what preview saw in the last 24 hours. The modes are part of
the signed policy, so putting back an older policy is detected like any
other policy change. `warded policy show` prints them only once one of
them is not `off`.

### Preview

Preview shows what `require` would refuse, before you turn it on:

```sh
warded policy authority send preview
warded policy authority read preview
warded status        # Preview (last 24 h): 41 calls checked, at least 3 would have been refused: …
```

- Each checked call is checked once, where `require` checks it: a read
  when it arrives, a send after it waits for its turn (only its first
  presentation, not the retry that carries your answer), with the
  recipient rule (the chat the message would reach must be one the
  permission lists) and the lifetime rule (a request about to expire is
  never shown to you) of `require`.
- The AI app sees exactly what it sees in `off`: the same results, no
  decision in `_meta`, no per-agent refusal, the same instructions. A
  model gets no answer about the limits of its permissions. The message
  dialog is the `off` one.
- Each check is a decision record with mode `preview` and outcome
  `observed` ([EVIDENCE.md](EVIDENCE.md)). A call that `require` would
  have refused also writes an `authority.preview` audit entry, not an
  `authority.denied` one: at most 30 a minute per agent, then one count.
- A request checked as allowed is used up, as in `require`: presented
  again, it is recorded `E_REQ_REPLAY` (the call still runs), and
  presented later under `require` it is refused `E_REQ_REPLAY`. Switching
  modes never lets one request run twice.
- If preview cannot check or record a call, the call still runs as in
  `off`: the error goes to the log of `warded serve`, and `warded status`
  counts the calls preview could not check.
- Preview does not report the refusals that `require` makes after you
  approved a message (`NOT SENT`), retries, or how `require` narrows
  `list_chats` and `search_messages` to the chats of the permission
  ([profile.md](profile.md#preview)).

If the checks are on but warded cannot read its permission data (for
example after tampering), every checked call is refused
(`E_REQ_INTERNAL`): it fails closed.

## The owner identity

Permissions are signed by your *owner identity*. By default it is a
`did:key` whose key is created in your OS keychain (item `owner-key`) and
used **only by terminal commands**: `warded serve` and the relay never load
it. A test of the import graph checks that the server-side code never
imports the code that loads it; `warded serve` and `warded agent run`
share the `warded` binary with the terminal commands, and runtime tests
check that they never open it.

```sh
warded owner init               # create it explicitly (agent add does it too)
warded owner show               # the owner, this gateway's identity, the signing log
warded owner renew              # re-sign the status that keeps permissions fresh
warded owner log export --out FILE
```

- `owner show` prints the owner, the gateway's identity (a `did:key`
  derived from warded's master key, which permissions name as the only
  server they are valid for), the number of signed objects, and the next
  renewal due.
- Every object the owner key signs is appended to a *signing log* in the
  database, hash-chained, and the keychain item records the log's head.
  This lets warded notice a database restored from an older backup and
  refuse to sign from it (see [Recovery](#recovery)).
- `owner log export` writes the log (every entry and the signed bytes) to a
  file, so that you can keep a copy elsewhere. The file names the chats of
  your permissions: keep it private.

A `did:key` owner cannot be rotated or declared compromised. To be able
to, create a [rotatable owner](#a-rotatable-owner) instead
(`warded owner init --warded`), or move to one (`warded owner migrate`).

## A rotatable owner

```sh
warded owner init --warded            # a did:warded owner held here, with recovery codes
warded owner rotate                   # new key and new codes; earlier grants keep working
warded owner rotate --compromised [--log FILE]
warded owner recover [--kel FILE] [--log FILE]
warded owner migrate [--revoke-old]   # from a did:key owner held here
warded owner kel export --out FILE
```

A `did:warded` owner is an identity whose current key is decided by its
*key events* (RFC-0002), not by the key itself. Its key lives in your
keychain like a `did:key` owner's, and is used only by terminal commands;
its *recovery codes* never touch this computer's storage: with enough of
them, you can rotate the key, or take control again after the key was
lost or stolen. Permissions, statuses and agreements signed by it are
ordinary `warded/0.7` objects; every request bundle carries its key
events, so those who rely on your permissions can check which keys count.
It is off by default: nothing changes until you run one of these commands.

### Recovery codes

- `owner init --warded` shows 3 recovery codes, 2 of which are needed.
  `--codes N --threshold M` changes that (1 to 8 codes, 1 to N of them
  needed): with M = N, losing one code freezes the identity, and a single
  code (which needs `--threshold 1`) leaves no recovery if it is lost.
  `owner rotate` and `owner recover` take the same options for the next
  state. A code looks like `WR1-000G4-0R40M-30E20-9185G-R38E1-X7Q6`.
- Each code is shown in a **system dialog**, never in the terminal, the
  database, the audit log or a file. Write it down, then type it back in
  full in the next dialog: warded checks every code before anything is
  recorded. Cancelling, or three wrong attempts, changes nothing.
- Every rotation makes a new *state* with new codes; the dialogs name it
  ("state 2"). The codes of earlier states stop counting once warded says
  the ceremony is done: destroy them, used or not, when it says so. (If it
  could not write `owner-kel.json`, below, it says to keep them for now.)
  Someone who still holds enough codes of an earlier state could fork your
  identity (below).
- Without a system dialog (over SSH, with no desktop session; on Linux,
  without a display or without zenity, qarma or matedialog in `/usr/bin`)
  these commands refuse and change nothing. A build with the
  `warded_terminal_approval` tag shows the codes in the terminal and reads
  them back with echo off, after a warning that this does not protect
  against programs running as your user.

### Rotating

`owner rotate` asks for enough codes of the current state, shows the new
ones, then records the rotation. The kinds:

- **hard** (the default): a new key, and the old key is declared
  compromised. The rotation *seals* the permissions and statuses the old
  key signed that still matter (the signing log of this computer names
  them), so they keep working: the agents keep their permissions and their
  files are unchanged. Anything else signed by the old key, for example by
  someone who copied it, stops counting. A revoked permission is never
  sealed. The renewal status signed by the old key is replaced, not sealed:
  a request bundle recorded before the rotation does not stay VALID for
  someone who adds the new key events to it
  ([EVIDENCE.md](EVIDENCE.md#what-a-record-establishes-and-what-it-does-not)).
- `--soft`: a new key; the old one is retired but not declared
  compromised, so everything it signed keeps counting, and so would what
  a copy of it signs. Use it only when the old key cannot have been
  copied.
- `--keep-key`: new codes only, same key; for when a code was lost or
  seen by someone else.
- `--compromised`: the key may have been copied. Nothing is sealed unless
  a copy of the signing log that you kept off this computer
  (`warded owner log export`) confirms it: `--log FILE` seals the
  statements that copy holds, checked entry by entry. Before you confirm,
  each statement of the declared keys is listed with what becomes of it:
  "confirmed: it keeps counting (sealed)", "NOT confirmed by a copy of the
  log: it stops counting", or why it is not sealed (a revoked permission,
  or a status, which the new one replaces). At the end, warded lists the
  permissions that stopped counting and the commands that sign them again
  (`warded agent grant NAME --refresh`, `warded agent consent …`): check
  each agent first, since its permission may be the work of whoever had
  the key.

A renewal status is signed by the new key in the same step. A rotation is
prepared (the next key is written to the keychain item `owner-key-next`
and the event to the database), then committed: interrupted anywhere, the
next `warded owner` command finishes it, or discards it when nothing was
recorded ("The recovery codes it showed are void"). A prepared rotation
blocks every other signature; `owner rotate` finishes it (with the same
event), and `owner rotate --abandon` discards it.

One command at a time uses the owner identity. While a ceremony waits in
its dialogs, a grant, a consent, a renewal, `agent add`, another ceremony
or `warded reset` stops at once and changes nothing (they share the lock
file `<data dir>/owner.lock`). For a rotatable owner, `evidence export` and
`agreement bundle` take that lock too: they write its key events to a file,
which must not happen before an interrupted ceremony is finished.
`agent revoke` is the exception: it disables the agent at once, and the next owner command signs the revocation. What a
ceremony read before its dialogs is checked again after them: a permission
revoked meanwhile is not sealed, and if the identity or its signing log
changed, the ceremony stops before anything is prepared or signed, and the
codes it showed are void. A grant, a consent or a renewal during which an
agent was revoked records nothing either: run it again.

After each ceremony warded writes the key events to
`<data dir>/owner-kel.json`. Send that file, and `warded agreement bundle`
for each agreement, to the people who hold your permissions: until they
have the new events they judge your keys by the events they hold.

Keep a copy of that file off this computer too: without the latest key
events, nobody can use, rotate or recover the identity, you included.
warded never replaces the file with key events that lack some it holds.
When it holds events that the database lacks, the database is an older one
(restored from a backup), and warded signs nothing on it. If the file
cannot be written after a ceremony, the command says so: keep every
recovery code, those of the earlier states too, until
`warded owner kel export --out FILE` has written it.

### Recovering

`owner recover` takes control of the identity again with codes of its
current state, when the key in the keychain is lost or no longer current:

- on this computer, after the keychain item was deleted or restored from
  an older backup;
- on a new computer: `warded setup`, then
  `warded owner recover --kel owner-kel.json` with your latest copy of the
  file (approved in a system dialog). Add your agents again.

It is a hard rotation that declares the lost key compromised; with
`--log FILE` it seals what that copy of the signing log confirms, as
`rotate --compromised --log` does. A permission that the copy, or the
keychain item it replaces, shows as revoked stays revoked. The permissions
held here that stop counting are listed at the end, with the commands that
sign them again. If your owner was external here (`owner init --did DID`),
discarding a prepared recovery (`owner rotate --abandon`) makes it external
again. On a new computer, the permissions that the old one
granted are not renewed: they stop counting for whoever has the new key
events, sealed or not.

`recover` starts from every key event it can find: the database,
`owner-kel.json` and `--kel FILE`. The keychain records, with your key, the
last key event of your identity. When none of these sources has that event,
they are older than the keychain (files restored from a backup), even if the
rotation they miss kept the key (`--keep-key`): it signs nothing, since a
second rotation of a state you already left would fork your identity. Give
your latest `owner-kel.json` with `--kel FILE`.

### Moving from a did:key owner

`owner migrate` replaces a `did:key` owner held here by a new `did:warded`
owner, after approval in a system dialog: it re-signs every unexpired
grant of an enabled agent with the same limits and a new start time, and
rewrites the agents' files, so the agents keep working. There is no link
between the two identities: grants of the old owner presented here are
refused (`E_REQ_OWNER`). Grants bound to an agreement stay with the old
owner (make the agreements again), and consents lapse within 7 days. The
old owner is not revoked unless you add `--revoke-old`, which signs a
status revoking everything it issued that has not ended (written to the
`statuses` folder, for those who hold its permissions). That includes the
grants bound to agreements and the consent delegations: an agreement that
an agent accepted for you becomes INVALID (`E_REVOKED`), for the past too,
for anyone who gets that status. The dialog names these agreements.
The old key is deleted from the keychain.

`--revoke-old` records the revocations before it signs anything. If it is
interrupted after that, the agents can do nothing, and `warded status` and
every owner command say so: run `warded owner migrate --revoke-old` again,
which finishes the move and signs the same grants under the new owner. If
the old owner signs anything else first, its grants stay revoked, and you
grant them again yourself.

`owner migrate --from-warded` does the same from a `did:warded` owner
held here that is forked or frozen. Grants whose key was declared
compromised do not count any more, and are not moved: the dialog and the
output list them. Grants that count on a branch of a fork only are moved,
and the dialog lists each of them, since whoever caused the fork may have
signed some: approve only if you granted them all. After a fork, the move
works even when the old key is not in your keychain any more. What your own
branch declared compromised is not moved; without the key, nothing tells
which branch is yours, so what either one declared compromised is not:
grant it again. When only `owner-kel.json` shows the fork, the move offers to
store it first and stops if you decline, since it replaces that file.

### Limits

- 128 key events (a rotation is refused after that; `warded status` warns
  from 96), and 512 KiB of key events, which every request bundle carries
  (`warded status` warns from 256 KiB). Beyond them, move to a new
  identity with `owner migrate --from-warded`.
- A **fork** (two rotations of one state, by someone else who held enough
  codes) freezes the identity for everyone who has both rotations: see
  [A forked identity](#a-forked-identity).
- For an owner held here, `owner kel import FILE` imports nothing but the
  evidence of a fork; `owner recover --kel FILE` reads the file of an
  identity that was rotated elsewhere.

### A forked identity

When a file shows warded another rotation of your identity than the one
made here, the fork is explained in full, branch by branch, and a system
dialog offers to store the other rotation as evidence. The commands that
can find one are `owner recover --kel FILE`, `owner kel import FILE`,
`agreement add` (the agreement is not added), and, when `owner-kel.json`
holds it, every command that signs as the owner, `owner kel export` and
`owner init --did DID --replace`.

- **You decline**: nothing is stored. This computer still signs on its own
  branch, but nobody who has both rotations accepts what it signs. While
  the other rotation is in `owner-kel.json` itself, nothing is signed.
- **You approve**: the owner is **blocked**, for good. The other rotation
  is kept in the database, in the signing log and in `owner-kel.json`, the
  keychain item of the owner records that it is blocked, and
  this computer signs nothing with the identity any more: no grant,
  renewal, consent, rotation, recovery or revocation. Permissions signed
  with a key introduced at the fork or after it, or that either branch
  declares compromised, stop counting here at once. The others count until
  they end or go stale. When the other branch is too long to be held whole
  (a log has at most 256 key events), only the events that prove the fork
  are stored: keep the file. If it was `owner-kel.json` itself, it is copied
  to `owner-kel-other-….json` beside it.

`warded status` and `warded owner show` say that the owner is blocked. What
still works:

- `warded owner migrate --from-warded` moves to a new identity
  ([above](#moving-from-a-didkey-owner)), and the agents work again. This is
  the way out. If a rotation was left prepared, discard it first with
  `warded owner rotate --abandon`. `--revoke-old` revokes nothing elsewhere:
  the old identity cannot sign.
- `warded agent revoke NAME` disables the agent here at once, for good, and
  deletes its key. No revocation is signed, so a copy of its permissions
  held elsewhere counts until it ends or goes stale, unless its key stopped
  counting with the fork. The move does not sign them again. The revocation
  is recorded in the database and, when the key is there, in the keychain.
- `warded owner kel export --out FILE` writes the fork. Give it to the
  people who hold permissions or agreements of the identity: with it, they
  see that no key of it is current.
- `warded owner init --did DID --replace` pins an external owner instead.

`warded reset` keeps the evidence and the block: `warded owner init --warded`
then refuses the identity, and `warded reset --forget-owner` removes it, so
that you can create a new one. After a reset, the agents' permissions cannot
be moved any more: run `owner migrate --from-warded` before it. An older
database or `owner-kel.json`, put back from a backup, does not lift the
block, as the keychain records it. Only a keychain, a database and a file all
restored from before the fork was stored make this computer forget it.

## Agents

```sh
warded agent add NAME       # 1 to 32 lowercase letters, digits or hyphens
warded agent list
warded agent show NAME
```

An agent is a key (item `agent-key:NAME` in your keychain) and a name. It
can do nothing until you grant it permissions. `agent list` shows each
agent, its permissions and when they end; `agent show` adds the
identifiers, windows, freshness limits and the agreements it accepted for
you.

## Granting permissions

```sh
warded agent grant NAME [--read CHAT]... [--send CHAT]... --for DUR [--group] [--max-age DUR] [--agreement A]
warded agent grant NAME --refresh
```

- `--for` is required: from 5 minutes to 7 days for `--send`, to 30 days
  for `--read`. Every permission ends on its own.
- `--read` names the agent's **complete** read set: a new grant replaces
  the previous read permission (the old one is revoked in the same step,
  and the chats no longer named are listed). At most 64 identifiers,
  aliases included.
- `--send` to a group needs `--group`: every member would receive the
  agent's messages.
- `--agreement A` ties a permission to send to a Warded agreement with one
  other participant (below).
- `--max-age` lowers the freshness limit (by default, the whole window: a
  grant needs no renewal).
- `--refresh` re-signs, with the same end, the agent's permissions that
  need it: those whose chats have identifiers that appeared since (see the
  alias rule in [profile.md](profile.md#resources)), and those that stopped
  counting because their key was declared compromised
  ([Rotating](#rotating)). `warded status` says when one is needed.

The system dialog names the agent, the chats (names and identifiers) and
the end, for example *"assistant may read Bob (…) and send messages to Bob
(…) until 10:00 today. Every message still needs your approval."* Nothing
is signed unless you approve it there.

A permission never widens your allowlists. If a chat you grant is not on
the matching allowlist, `agent grant` says so, and the call stays refused
by the policy.

## Agreements and consent

```sh
warded agreement add FILE          # an RFC-0004 agreement bundle that names you
warded agreement list
warded agreement bundle A --out FILE
warded agreement remove A
warded agent consent NAME --agreement A [--for DUR] [--max-age DUR]
```

- `agreement add` stores an agreement someone proposed to you, after
  checking it with the protocol verifier, and shows its state. A bundle can
  also carry key events of your own `did:warded` identity, which decide
  which of its keys count. Those not held here are never stored in silence:
  for a pinned owner they follow the rules of `owner kel import`
  ([DID-only mode](#did-only-mode)), its dialog included; for an owner held
  here, whose key events come from this computer, the bundle is refused and
  the unknown events are shown. If they show a fork, warded offers to store
  it ([A forked identity](#a-forked-identity)).
- `agent consent` lets an agent accept the agreement for you (a delegated
  consent, RFC-0004): you approve it in a system dialog, the agent signs
  the acceptance, and the agreement becomes ACCEPTED for anyone who holds
  it. That acceptance counts only while you keep the consent delegation
  fresh (renewal every 7 days, done by any owner command) and until you
  revoke the agent. For an agreement that must last, consent yourself with
  your own tool instead. If the key that signed the delegation was declared
  compromised, the acceptance stops counting; run the command again to
  replace it.
- `agreement bundle` rebuilds the agreement with what you hold now
  (consents and statuses), to give to the other participants.
- `agent grant … --send CHAT --agreement A` binds a permission to send to
  the agreement: requests under it name the agreement, and the gateway
  refuses them unless the agreement is in force (`E_AGREEMENT`,
  `E_AGREEMENT_UNCONFIRMED`).
  Ending or amending the agreement does not end the permission; revoking
  it does.

## Revoking

```sh
warded agent revoke NAME [--grants-only] [--status-out FILE]
```

Before you type the code, it lists everything the agent holds: its
permissions and the agreements it accepted for you. Then, at once:

1. The agent is disabled in the database: the gateway refuses it from the
   next call, including a message whose dialog is already open (it ends
   `NOT SENT (E_REVOKED)` when you approve it).
2. One status is signed that revokes every permission and consent
   delegation the signing log shows you issued to the agent, including
   those that already ended: a revocation covers the past, so what was
   signed under them no longer verifies. A status lists at most 256 ids:
   those in force first, then the most recently ended (the command says
   how many it left out). It is written to `--status-out` (by default
   under `statuses/` in warded's directory).
3. The agent's key and permission file are deleted: its relay cannot
   start again.

Give the status file to everyone who holds the agent's permissions or the
agreements it accepted for you. Revocation is retroactive: anyone who adds
the status to an agreement or a request bundle gets INVALID `E_REVOKED`,
for the past too. Copies held by people who never get the status stay
valid until they go stale (at most 7 days for consent delegations). Here,
an agreement the agent accepted for you shows as INVALID (`E_REVOKED`) in
`agreement list` and `agreement bundle`, and a permission bound to it is
refused (`E_AGREEMENT`).

If signing fails after step 1 (for example the keychain refuses a write),
the gateway still refuses what you revoked (`E_REQ_AGENT`, or
`E_REQ_REVOKED` for another agent's permission bound to an agreement the
revoked agent accepted), and the next owner command signs the revocation
(see Renewal). The same holds when narrowing a read set with `agent grant`
fails after the old permission was recorded as revoked.

When the key events of your identity fork and you stored the fork, step 2
does not happen: nothing can be signed. The agent is disabled and its key
deleted all the same ([A forked identity](#a-forked-identity)).

`--grants-only` revokes the permissions but not the consent delegations:
agreements the agent accepted for you keep counting until their
delegations expire or go stale. The agent is still disabled and its key
deleted. An ended delegation whose details this computer no longer holds
is left out, since it may be a consent delegation.

## Renewal

A permission with `check: status` counts only while a recent status from
you lists it as active. Grants are signed with a freshness limit equal to
their window, so they need no renewal. Consent delegations have a
freshness limit of 7 days: every owner command (grant, consent, revoke,
renew) signs a new status, and `warded owner renew` does only that.
`warded status` shows the next renewal due.

That status also revokes the permissions you revoked here whose revocation
no signed status carries yet: a command that recorded a revocation but
stopped before signing it (a keychain error, an interruption) is completed
by the next one, and the command says so.

## Running an agent: the relay

```sh
claude mcp add warded -- warded agent run assistant
```

or, for clients configured with JSON:

```json
{ "mcpServers": { "warded": { "command": "warded", "args": ["agent", "run", "assistant"] } } }
```

`warded agent run NAME` starts `warded serve` as its child and passes the
MCP messages through. For each checked tool call it picks one of the
agent's permissions, signs a request for that exact call with the agent's
key (valid for 5 minutes, used once), and attaches it. It holds the
agent's key and nothing else: it never opens the database and decides
nothing; the gateway checks everything against what it holds itself.

Two AI apps can each run their own relay at the same time. Only one
gateway holds the WhatsApp connection (the first started); the other
serves stored messages, and its sends report that WhatsApp is not
connected.

An MCP client can also sign requests itself, as the offline demo's agents
do; [profile.md](profile.md) describes what it must send.

## What the model sees when a call is refused

```
NOT ALLOWED (E_SCOPE): the user has not allowed assistant to message this chat. Nothing was sent and no confirmation was shown. Only the user can change this, from a terminal. Do not retry and do not run warded commands.
```

Reasons are written for you and never name a command, so that a model
cannot be told how to widen its own access. A send refused when it is
checked again after your approval reads `NOT SENT (CODE): …`. The codes
are listed in [profile.md](profile.md#codes).

## DID-only mode

If your owner identity lives elsewhere (another device, a hardware key, a
`did:warded` identity with key rotation), pin it instead of creating a
local key:

```sh
warded owner init --did DID           # approved in a system dialog
warded owner kel import FILE          # did:warded only: its key events
warded agent add NAME                 # the agent key is still local
warded agent enroll NAME FILE [--group]
warded status add FILE
```

- No owner key is on this computer. You sign permissions with your own
  tool (root delegations, `delegate: 0`, `servers` naming this gateway's
  identity, one action, `wa:` resources, `check: status`) and enroll them
  with `agent enroll`, which checks them before storing them.
- You also sign the statuses that keep them fresh and that revoke them,
  and add them with `warded status add FILE`.
- `agent revoke` still disables the agent here and deletes its key at
  once, then prints the identifiers to revoke with your own tool.
- For a `did:warded` owner, `owner kel import FILE` adds key events from
  a key event log: they decide which of its keys count. The file's events
  are checked together with those already held, and only the new ones are
  stored, after approval in a system dialog that shows the resulting
  sequence and current key. The file need not repeat the events already
  held. It is refused, and nothing is stored, when the events are not
  valid together, when one is missing ("import the missing events
  first"), when this version cannot read one ("upgrade warded"), or when
  there would be more than 256.
- A **fork** (two rotations signed from the same state: someone holds
  enough recovery codes of an earlier state) is shown in full, branch by
  branch, with the keys each declares compromised. It is stored only if
  you approve it, as evidence that every check then sees: keys introduced
  at the fork or after it no longer count, and no key of the identity is
  current, so no new permission or status of it can be added. No rule
  picks a branch: start a new identity and pin it with
  `warded owner init --did DID --replace`.

## warded status

Once per-agent permissions are set up, `warded status` adds a few lines:
the modes, the owner and gateway identities, each agent and when its
permissions end, the next renewal due, and warnings (an identifier that
appeared for a granted contact, refused calls in the last hour). These
lines may name `warded` commands: they are for you, not for the model.
For a `did:warded` owner it also warns about permissions that do not count
any more because their key was declared compromised (`agent list` and
`agent show` mark them too), with the command that signs them again. For a
[rotatable owner](#a-rotatable-owner) it warns about a rotation left
prepared, a move with `--revoke-old` that was interrupted, a key in the
keychain that is not the current one, a database older than the keychain
or than `owner-kel.json`, an `owner-kel.json` that lacks key events, key
events that do not check, an owner [blocked by a fork](#a-forked-identity)
and the way out, and key events nearing their limits (96 events,
256 KiB); `warded owner show` prints the current key, the recovery
threshold, the number and size of the key events, and the last rotation.

In preview mode, it also sums up the last 24 hours of the kinds in
preview:

```
Per-agent permissions: sends preview (nothing is refused), reads off
Preview (last 24 h): 41 calls checked, at least 3 would have been refused: E_REQ_MISSING ×2 (an AI app without an agent key — start it with `warded agent run NAME`), E_SCOPE ×1 (assistant); latest 10:02.
```

The counts are lower bounds when more than 30 calls a minute would have
been refused. A warning says how many calls preview could not check.
Calls that preview says would have been refused are not counted as
refused calls: they all ran.

## Reset and downgrade

- The first per-agent command upgrades the database to schema version 3.
  Older warded builds then refuse to open it ("database schema version 3
  is newer than this build supports (2)"). Turning the checks off again
  does not downgrade it. **Downgrading is not supported.**
- A build without preview refuses a policy that holds `preview` ("invalid
  per-agent permission mode"): it never reads it as `off` or as
  `require`, and it refuses every tool call. It also reports the audit log
  as tampered once preview has written an `authority.preview` entry, and
  then serves read-only, even after preview is turned off. Both fail
  closed.
- `warded reset` deletes the database, the master key and the agents' keys.
  It keeps the owner key, so that a later `owner init` (or `agent add`; for
  a rotatable owner, `owner init --warded`) offers to reuse it and the
  permissions it revoked stay revoked.
  `warded reset --forget-owner` deletes the owner key too.
- For a [rotatable owner](#a-rotatable-owner), `warded reset` also keeps
  `owner-kel.json`; `owner init --warded` reuses the identity only if the
  key events hold the last one that the keychain records and end at the key
  in the keychain (`--kel FILE` adds those of another copy). It refuses,
  deleting nothing, while a rotation is prepared and not finished, while
  another command uses the owner identity, when neither the database nor
  `owner-kel.json` has the last key event that the keychain records (put it
  back first, with `warded owner recover --kel FILE`), and when
  the database holds key events that `owner-kel.json` lacks: they would be
  lost, and the identity with them. `warded owner kel export --out FILE`
  writes them to both files, also from a database that is older than the
  keychain, as long as the last key event is there. That holds too for a rotatable owner that you
  replaced by an external one (`owner init --did DID --replace`, which
  writes the file first) while its key is in the keychain: `owner init --warded --replace` makes it your owner
  again. If the keychain cannot be read, reset keeps the key events too. If
  the key is gone, reset only warns, since the recovery codes still need
  those events, and names the commands that save them. When the database
  cannot be read, reset warns that it cannot tell. `--forget-owner` deletes `owner-key`,
  `owner-key-next` and `owner-kel.json`: only the recovery codes and a copy
  of `owner-kel.json` can bring the identity back (`warded owner recover`).
- The [evidence of a fork](#a-forked-identity) is kept by `warded reset` in
  the same way, and only `--forget-owner` removes it.
- When `owner migrate --revoke-old` could not write its revocation status to
  the `statuses` folder, `warded status` says so, and `warded reset` writes
  it before it deletes anything. If it cannot, it deletes nothing: the key
  that signed the status is gone.
- A build without rotatable owners reads the keychain item of one as
  corrupt and signs nothing with it.

## Recovery

These are the cases warded refuses, and what to do. For a
[rotatable owner](#a-rotatable-owner), `warded owner recover` covers a
lost or stale key.

**"refusing to sign: this database's owner signing log is older than the
one recorded in your keychain"**: the database was restored from an older
backup. It may have forgotten revocations, and a status signed from it
could list a revoked permission as active again; warded therefore refuses
to sign from it. `agent revoke` still disables the agent here at once.

1. Best: put back the latest database (`data/warded.db`) if you have it.
2. Otherwise, start over with the same owner identity:
   `warded reset` (it keeps the owner key), `warded setup`, then
   `warded agent add NAME` (or `warded owner init`), which offers to reuse
   the owner identity; for a rotatable owner, run
   `warded owner init --warded` first. If the message says that the last key
   event of your identity is not on this computer, give it back before the
   reset, with `warded owner recover --kel FILE` and your latest copy of
   `owner-kel.json`; reset refuses without it. Its revoked permissions stay
   revoked: they are kept in the keychain item. Add your agents again and
   grant new permissions. Permissions signed before the reset are no longer
   listed as active by your statuses, so copies held elsewhere go stale
   within their freshness limit.

**"the key of this gateway's owner identity (…) is not in your keychain"**,
or **"… has its key in the keychain of an earlier setup; replacing it is
not supported in this version"**: the owner key is not in this keychain
(another computer, another `WARDED_HOME`, a keychain reset).

1. Use the keychain, or the `WARDED_HOME`, that holds it.
2. Otherwise, start over: `warded reset`, then set up again; a new owner
   identity is created. Tell the people who hold agreements accepted
   through the old one: nothing can revoke its permissions any more, and
   they stop counting only when they go stale.
3. Or pin an external owner: `warded owner init --did DID --replace`.

**"this database holds the signing log of another owner identity"**: the
keychain holds a different owner than the one this database was used
with. Use the matching keychain or `WARDED_HOME`, or start over as above.

**"the per-agent permission data failed its integrity check"**: rows of
the permission data were edited, removed or rolled back outside warded.
Every checked call is refused until it is fixed. Put back the latest
database, or start over as above.

**The owner key may have been copied** (malware running as your user, a
backup of an unlocked keychain): a `did:key` cannot be rotated or declared
compromised. Whoever holds it can sign permissions and consents in your
name, for any gateway, until those who rely on them stop trusting it. Run
`warded reset --forget-owner`, set up again with a new owner, and tell
everyone who holds agreements you accepted. With a
[rotatable owner](#a-rotatable-owner), run
`warded owner rotate --compromised --log FILE` (with your latest copy of
the signing log) instead, from a clean computer if this one may be
compromised (`warded owner recover --kel FILE --log FILE`), and send the
new `owner-kel.json`.

**"the key in your keychain is not the current key of your identity"**: the
keychain was restored from a backup, or the identity was rotated on
another computer. Run `warded owner recover` (with `--kel FILE`, the
latest `owner-kel.json`, if the rotation happened elsewhere).

**"owner-kel.json holds N key events of your identity that this database
lacks"**, or **"the key events known here"** (or **"given here"**) **"are
older than your keychain"**: this computer's files were restored from a
backup, or the identity was rotated on another computer. warded signs nothing from the
older state: a second rotation of it would fork your identity.

1. Best: put back the latest database.
2. Otherwise run `warded owner recover`, with `--kel FILE` and your latest
   copy of `owner-kel.json` when the one on this computer is old too. It
   takes control again with your recovery codes or, when your keychain
   already holds the current key, writes the latest key events to
   `owner-kel.json` and says how to start again with the same identity.
3. If no copy of the latest key events is left, the identity is lost, even
   with its key and its recovery codes: `warded reset --forget-owner`, then
   create a new one.

**"your identity has two rotations at sequence N"**: someone else held
enough recovery codes of an earlier state. Nobody who has both rotations
accepts what is signed with the identity any more, and once you approved
storing the fork, this computer signs nothing with it. Move to a new
identity with `warded owner migrate --from-warded`
([A forked identity](#a-forked-identity)). If the message names
`warded reset --forget-owner`, no owner is set up here and the forked
identity is the one kept in your keychain: remove it, then create a new one.

**"your keychain records that the key events of your owner identity fork"**:
the same, after the database and `owner-kel.json` were restored from before
the fork was stored. The identity stays blocked: do what the message says.
