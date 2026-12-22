# warded threat model

This document describes what warded protects, against whom, and where its
protection ends. If you find a gap between this document and the code, please
report it (see [SECURITY.md](SECURITY.md)).

## System overview

```
 MCP client (Claude Code, Claude Desktop, Cursor, ...)
        |  stdio (JSON-RPC), spawned by the client, same OS user
        v
 warded serve ── policy check ── human confirmation ── whatsmeow ── WhatsApp servers
        |
        v
 encrypted SQLite (AES-XTS VFS)   <──  master key in OS credential store
```

- warded runs as a child process of the MCP client, as the same OS user.
- It speaks MCP over stdin/stdout only. It opens no listening sockets.
- Its only network peer is WhatsApp's infrastructure, via whatsmeow (linked
  device, end-to-end encrypted Signal protocol).
- The policy is changed only through the `warded policy` CLI.

With per-agent permissions (Warded `warded/0.7`, off by default, see
[docs/authority.md](docs/authority.md)):

```
 MCP client
        |  stdio, same OS user
        v
 warded agent run NAME  (relay: holds the agent key only; signs a request per tool call)
        |  stdio, child process
        v
 warded serve ── per-agent check ── policy check ── human confirmation ── whatsmeow
        |          (VerifyRequest on a bundle built from the gateway's own data)
        v
 encrypted SQLite: permissions, statuses, agreements, owner signing log,
                   single-use table, decision records

 terminal commands (warded owner|agent|agreement|policy authority)
        └── the only users of the owner key (OS credential store)
```

- The owner key signs permissions (delegations), consents and statuses. It
  is loaded only by terminal commands. The server-side packages (the MCP
  server, the gate, the relay, the authority store, the agent key, the
  record codec, the profile) never import the code that loads it, which an
  import-graph test enforces.
  `warded serve` and `warded agent run` share the `warded` binary with the
  terminal commands, so that code is linked into the program they run:
  their own files do not import it (the same test), and runtime tests
  check that they never open the owner key (`serve` opens no
  credential-store item, the relay only its agent's key).
- Each agent has its own key, held by its relay. The relay never opens the
  database and decides nothing.
- No MCP tool can obtain, change, enroll or revoke a permission:
  permissions, statuses, agreements and key events enter only through the
  CLI.

## Trust assumptions

- **Trusted:** the human at the keyboard, the local OS user account and
  anything running as it, the OS credential store, the Go toolchain and the
  dependencies pinned in `go.sum`.
- **Untrusted:** the content of every incoming message, contact name, group
  subject, caption and file name; the language model and anything it
  produces; other OS users on the same machine; anyone who obtains a copy of
  the disk or a backup; the network.
- **Partially trusted:** the MCP client. It is trusted to launch warded and
  relay tool calls, and to display elicitation requests faithfully when that
  confirmation channel is used.
- **Per-agent permissions change none of this.** The relay, the gateway and
  the terminal commands all run as your user, and each agent key is as safe
  as the credential store it is in:

  > An agent is a key: any program running as the same user can act within that agent's grants. Warded gives each agent least authority, expiry and revocation, not isolation from other software of the same user.

## Assets

| Asset                         | Why it matters                                                                   |
| ----------------------------- | -------------------------------------------------------------------------------- |
| WhatsApp device session keys  | Whoever holds them can read and send as you on WhatsApp until the device is unlinked. |
| Message history and contacts  | Private correspondence, phone numbers and names of third parties.                |
| The ability to send as you    | Impersonation, scams sent to your contacts, account bans.                        |
| The policy                    | Decides which chats the model can see and write to.                              |
| The master key                | Decrypts all of the above.                                                       |
| The audit log                 | Your record of what was sent and when the policy changed.                        |
| The owner key (opt-in)        | Signs permissions, consents and statuses in your name, for any gateway and any agreement. |
| Recovery codes (opt-in)       | For a `did:warded` owner held here: enough codes of the current state rotate its key, or take control of it again; enough codes of an earlier state can fork it. |
| Agent keys (opt-in)           | Each signs requests within its agent's permissions.                              |
| The gateway identity G        | Derived from the master key; permissions are valid for this gateway only. It signs nothing. |
| Permission data               | Permissions, statuses, agreements, the owner signing log and the enrolled agents: they decide what each agent may do. |
| The single-use table          | Keeps each signed request from being used twice.                                 |
| Decision records and bundles  | What the gateway decided, on which signed bytes.                                 |

## Adversaries

### 1. Malicious message senders (prompt injection)

Anyone who can message you, or add you to a group, controls text that the
model will read: message bodies, display names, group subjects, captions, file
names. They may try to make the model leak other chats, send messages, or
change settings.

Defences:

- The model can only read chats on the read allowlist; nothing is readable by
  default.
- Third-party text is wrapped as untrusted content with a notice. This is a
  labelling aid, not a boundary.
- The model has no tool to read or change the policy, so it cannot widen its
  own access.
- Sending is off by default, limited to the write allowlist, rate-limited, and
  every message requires explicit human approval showing recipient, number
  and full text.
- No presence or read receipts are sent, so senders cannot learn that the
  model (or you) read their message.

Residual risk: the model may summarise injected content misleadingly or leak
data from one *readable* chat into a draft to another *writable* chat. The
confirmation step shows the full text so you can catch it.

### 2. Malicious or compromised AI agent

The model, or the client/provider running it, may act against you.

Defences:

- Same as above: allowlists, no policy tools, mandatory confirmation, rate
  limits, audit log.
- The confirmation is obtained by warded, not reported by the model. A
  `ConfirmedDraft` can only be created by the confirmation code, and the
  WhatsApp layer only sends a `ConfirmedDraft` whose text hash still matches.
- Fail closed: any error, timeout or missing channel means no send. The
  approval is written to the audit log before the message is transmitted; if
  that write fails, nothing is sent. A send whose outcome is unknown (timeout
  after transmission) is counted against the rate limits and reported as
  "delivery unknown" so it is not retried blindly.
- The approval text shows trusted fields (chat ID, number, group or direct
  chat) before the contact-chosen name, which is reduced to one quoted line.
  Drafts containing invisible or formatting characters are refused, and long
  runs of blank characters are shown as a marker.
- Message IDs and other identifiers from the network are validated before
  they appear in the trusted part of tool output.

Not defended: everything the model is allowed to read is, by design, sent to
the AI provider.

### 3. Other local processes

Defences:

- No listening ports or webhooks, so other users and remote hosts cannot
  reach warded over the network, and there is no local API for malware to
  call.
- Config and data directories are created with mode 0700.
- The database is encrypted; the key is in the OS credential store, not in a
  file.
- A single-instance lock prevents two processes from fighting over the
  WhatsApp session. An instance that cannot take it serves stored messages
  read-only and retries, taking over when the owner exits. Every running
  server also holds an "in-use" lock shared, so `warded reset`, `logout` and
  `setup` refuse to run while any server has the database open.
- Each data directory (`WARDED_HOME`) has its own master-key item in the
  credential store; `warded reset` deletes only that directory's item.
- The stored policy is authenticated: its MAC, under a key derived from the
  master key, is bound to the newest `policy.changed` entry of the
  HMAC-chained audit log, so putting back an older policy (or deleting it) is
  detected and fails closed. Rolling back the *whole* database file, audit
  log included, to an earlier copy is **not** detected: there is no external
  anchor yet.
- Changes that give the AI more access (sending on, read-all on, new
  allowlist entries, a weaker confirmation channel, higher limits, longer
  retention) must be approved in a native OS dialog that shows its own code;
  the code never appears in the terminal. The "must run in a terminal" check
  of the CLI is only a guard against accidents: any process of your user can
  allocate a pseudo-terminal. On Linux without a graphical session, no dialog
  can be shown and warded falls back to a terminal code with a warning; that
  fallback does not protect against local programs.
- On Linux the dialog tool receives the text and code on stdin, never on its
  command line, so other users cannot read them from the process list.

Not defended: see "Out of scope" below for processes running as your user.

### 4. Disk, backup or device theft

Defences:

- The whole database, including WAL and temporary files, is encrypted at rest
  with AES-256-XTS (via the ncruces/go-sqlite3 "xts" VFS). Backups of the data
  directory (Time Machine, cloud sync) contain only ciphertext.
- The master key stays in the OS credential store.
- Optional retention purges old messages.

Not defended: a backup that includes both the data directory *and* an
unlocked copy of the credential store (for example an unencrypted full-disk
image of a logged-in Linux session with a plaintext keyring).

On macOS the master key lives in the file-based login keychain, which ignores
the "this device only" accessibility setting: the keychain file is included
in Time Machine and other backups, protected by your login password. Someone
with a backup containing both the data directory and the login keychain, and
your login password, can decrypt the database. Exclude the data directory
from backups if that matters to you.

Messages removed by retention are also removed from the full-text index
(SQLite FTS5 secure-delete) and the WAL is truncated after a purge.

### 5. Network attacker

Defences:

- warded's only connection is whatsmeow's, which uses WhatsApp's Noise
  handshake and Signal end-to-end encryption.
- No telemetry, update checks or other outbound connections.
- No link previews are generated, so warded does not fetch URLs found in
  messages.

### 6. Per-agent permissions (opt-in)

**Trust boundaries.** The gateway does not trust the relay: it rebuilds
every request bundle from the request it received and the permissions,
statuses and agreements it holds itself (nothing else from the call), and
verifies it with the protocol verifier. Any program holding an agent's key
could replace the relay. Between programs of the same user there is no
boundary at all (see "Trust assumptions").

Cases:

- **A stolen request.** A request is valid for at most 360 s (a lifetime of
  at most 300 s, plus 60 s of clock allowance), for the exact arguments of
  one call (a send's digest binds the text with a random salt), once (the
  single-use table), and for this gateway only. A stolen send request still
  needs your approval in the dialog.
- **A stolen agent key.** It acts within that agent's permissions until
  they end (at most 7 days for sending, 30 for reading) or you revoke the
  agent. The revoke
  disables the agent in the database at once, so this gateway refuses it
  whoever holds the key.
- **A stolen owner key (`did:key`).** It cannot be rotated or declared
  compromised. Its holder can sign permissions, consents and statuses in
  your name, for any gateway and any agreement, until those who rely on
  them stop trusting the identity. This gateway uses only permissions and
  statuses that entered through its CLI, so using them here also needs
  your user account. Recovery: `warded reset --forget-owner`, a new owner,
  and telling everyone who holds agreements you accepted
  ([docs/authority.md](docs/authority.md#recovery)). A `did:warded` owner,
  held here (`warded owner init --warded`, or `warded owner migrate`) or
  pinned in DID-only mode, supports key rotation.
- **A stolen owner key (`did:warded` held here).** Rotations are hard by
  default: the old key is declared compromised, and only the permissions
  and statuses the rotation seals keep counting, so whatever the thief
  signed stops counting for everyone who holds the new key events.
  `warded owner rotate --compromised` and `warded owner recover` seal only
  what a copy of the signing log kept off this computer confirms (`--log`),
  and never a revoked permission: without one, earlier grants stop counting
  too. The command lists them, and how to sign them again once you checked
  each agent.
  Residual risks: the thief can sign statuses that revoke, for good, the
  permissions the stolen key signed (denial of service, not a grant of
  authority); and whoever holds older bundles without the new key events
  still counts what the thief signed until they get them
  (`owner-kel.json`, sent after every ceremony; every bundle the gateway
  builds carries all the events it holds). `--soft` does not declare the
  old key compromised: a copy of it keeps signing validly, so the command
  says to use it only when the key cannot have been copied.
- **Recovery codes.** They are shown and typed back only in system
  dialogs, never written to the terminal, the database, the audit log or a
  file (a test looks for every code, and every owner key, in the output, in
  each decrypted row of the database, the audit log included, and in every
  file), and m of the n codes of the current state are needed to rotate. An
  AI app or a script driving
  the terminal cannot read them, and cannot rotate without them. Codes
  typed on a computer where malware captures input are captured: with m
  codes of a state, the attacker can later fork the identity from it, and
  freeze it. Recover from a clean computer, and destroy the codes of every
  earlier state (each ceremony ends by saying so). A build with the
  `warded_terminal_approval` tag shows the codes in the terminal, after a
  warning.
- **A rolled-back database or keychain item (`did:warded` held here).**
  Key events are entries of the owner signing log, so a database older
  than the keychain's record refuses to sign, and so does one that lacks
  key events that `owner-kel.json` holds. The keychain item also records
  the last key event (its id and its sequence), written together with the
  key once the database holds the event: a database, or a file given to
  reuse or recover the identity, that lacks this event is older, and is
  refused, also when the rotation it misses kept the key. A keychain item
  whose key is not the current one refuses too: `warded owner recover`
  rotates again, but only when the key events it has include the one the
  item records. Otherwise it signs nothing: a second rotation of a state
  already left would fork the identity. A consistent restore of the whole machine
  (database, files and keychain) rewinds the identity locally: the gateway
  signs with a key that a later rotation retired, and its own key events say
  VALID; relying parties that hold the newer events judge those signatures
  by them. Rotating from there needs codes of the restored state, which the
  user was told to destroy.
- **An interrupted ceremony.** The rotation is recorded in the database
  before anything is signed, the next key waits in its own keychain item
  (`owner-key-next`), and a resumed rotation signs the same event: a crash
  at any step is finished or discarded by the next owner command, and the
  gateway never signs two rotations of one state. What an owner command
  commits is on the disk (not only in a cache) before the previous key is
  destroyed and before anything it signed is given out, so that a power
  loss cannot undo it. `--abandon` discards a prepared rotation; if a
  signed copy of it leaked from a process that died, it forks the identity.
- **Two owner commands at once.** A ceremony waits in its dialogs for
  minutes. A lock file (`owner.lock` in the data directory) lets one
  command at a time use the owner identity, `warded reset` included, and
  what the ceremony read is checked again in the transaction that prepares
  or records it. The lock coordinates warded's own commands: it does not
  stop another program of the same user.
- **A lost key event log.** The key events are not secret, but nobody can
  check, rotate or recover the identity without the latest ones. They are
  in the database and in `owner-kel.json`, which warded never replaces with
  a log that lacks events it holds; `warded reset` refuses to delete the
  database while the file lacks some of its events, or while neither has the
  last key event that the keychain records (for an earlier owner
  that you replaced and whose key is gone, it only warns). A copy off this
  computer is up to you.
- **Migration.** `warded owner migrate` claims no succession between the
  identities: grants of the old owner are refused here (`E_REQ_OWNER`)
  and stay valid elsewhere unless `--revoke-old` revokes them; consents of
  the old owner lapse within 7 days, or are revoked with the grants by
  `--revoke-old`, which makes the agreements accepted through them INVALID
  for whoever gets the status. Grants whose key was declared
  compromised (on this computer's own branch, if the identity forks; on any
  branch when the key is lost) are not signed again, and those that count on
  a branch of a fork
  only, after the dialog listed each of them. Counterparties must be told out
  of band; agreements that name the old owner do not move.
- **Stolen recovery codes (`did:warded`).** Whoever holds enough rotation
  keys of an earlier state of the owner identity can sign a second
  rotation from it: a fork. `warded owner kel import` shows a fork in
  full, with the keys each branch declares compromised, and stores it only
  on approval, as evidence: every check then refuses keys introduced at the
  fork or after it (`E_KEL_DUPLICITY`), and no key of the identity is
  current, so no new permission or status of it can be added. No rule
  picks a branch: start a new identity. For an owner held here, any command
  that finds a fork in a file or an agreement shows it and offers to store
  it. On approval the owner is blocked: this computer signs nothing with the
  identity any more, revocations included, and the way out is a new identity
  (`warded owner migrate --from-warded`). `warded agent revoke` still
  disables an agent here at once, but its revocation is not signed: copies
  of its permissions elsewhere count until they end or go stale, unless the
  fork itself stopped their key. Someone with stolen codes can therefore end
  the identity, though not without your approval here. When you decline, this
  computer keeps signing on its own branch, and whoever has both rotations
  accepts none of it. The evidence is in the database, in the signing log
  that the keychain anchors, and in `owner-kel.json`, and the keychain item of
  the owner records that the identity is blocked. `warded reset` keeps the
  last two, so that only a keychain, a database and a file all restored from
  before it make this computer forget the fork. A log holds 256 key events: of
  a branch too long for it, what proves the fork is stored. The import
  checks the file's key events together with those already held, and refuses
  them, storing nothing, when they are not valid together, leave a gap or
  hold an element this version cannot read: stored, they would only make
  every check of the owner's keys INDETERMINATE. The owner's key events in
  an agreement bundle, which anyone who holds the agreement can send, follow
  the same rules and need the same approval.
- **Selective rollback.** Each row of the permission data carries a MAC,
  and the set of rows carries a MAC bound to the newest `authority.changed`
  entry of the HMAC-chained audit log. Putting back, deleting or adding any
  row (for example to re-enable a revoked agent) is detected, and every
  checked call is then refused (`E_REQ_INTERNAL`). The single-use table is
  deliberately not MAC-bound (ADR-0010): rolling back its pages lets a
  captured request that is still within its lifetime run once more.
- **Whole-file rollback, or a copy restored on a second host.** Rolling the
  whole database back, audit log included, is not detected (no external
  anchor), and neither is running a copy of the data directory and master
  key elsewhere. Such a copy may have forgotten a revocation or the
  requests already used: a revoked agent could be accepted again there
  until its permissions end, and a request could be used a second time
  within its lifetime (the exposure ADR-0010 states). Statuses already
  given to others keep applying for them, and the terminal commands refuse
  to sign from a database whose owner signing log is older than the
  keychain's record of it.
- **Forged evidence packs.** Anyone can write a pack. Its signed parts
  cannot be forged without the agents' and the owner's keys; `warded
  evidence verify` compares every result's owner and server with the pins
  or with `--owner` and `--server` (exit status 3 for an executed record
  that does not match). A pack can leave records or statuses out, and its
  times and outcomes are declarations ([docs/EVIDENCE.md](docs/EVIDENCE.md)).
- **A manipulated model.** Refusal texts never name a command, so that a
  model cannot be talked into widening its own permissions, and no tool
  touches them. A refusal before any prompt asks no human and does not
  count as a declined message.
- **Preview weakening `require`.** Preview mode checks calls and refuses
  nothing. Leaving `require` for it needs approval in a system dialog, as
  leaving it for `off` does. `require` never decides with a preview
  check: a send that arrived under preview and meets `require` once its
  turn comes is refused `E_REQ_MISSING`. What preview writes can only narrow
  `require`: a request preview checked as allowed is used up, so
  presented under `require` it is refused `E_REQ_REPLAY`. A build without
  preview refuses a policy that holds it, and so refuses every call
  rather than read it as `off` or `require`.
- **A model probing its permissions through preview.** In preview mode,
  what the AI app sees is exactly what it sees in `off`: results,
  `isError`, `_meta`, the tool list, the instructions and the timing of
  refusals. Decisions are only in `warded status` and in the evidence.

## What warded does NOT defend against

- **Malware or agents running as your OS user.** Anything with your user's
  privileges can read the credential store (subject to the OS notes below),
  run `warded policy` through a pseudo-terminal (narrowing changes only need
  a terminal code), drive the GUI to approve a dialog, read the confirmation
  code from the screen, or attach a debugger.
  An AI agent that has computer use or an unrestricted shell in addition to
  warded's tools falls into this category.
- **Auto-approved elicitation.** If your MCP client is configured to accept
  elicitation requests automatically (hooks, "always allow"), the human is no
  longer in the loop. Use `warded policy confirm os-dialog` to keep the
  approval outside the client.
- **Credential store without per-application access control.** On Linux
  (Secret Service) and Windows (Credential Manager), any process running as
  your user can read the master key once the keyring is unlocked.
- **Audit log tail truncation.** The HMAC chain detects modification,
  insertion and reordering of entries, but someone holding the key can delete
  the most recent entries and the remaining chain still verifies. There is no
  external anchor (yet) to detect that.
- **Terms of Service enforcement.** warded uses an unofficial protocol.
  WhatsApp may restrict or ban the account; no software measure prevents
  that.
- **Compromise of WhatsApp, the AI provider, or your phone.**
- **Supply-chain attacks** beyond what `go.sum`, pinned CI actions, Dependabot
  cooldowns, govulncheck and (once published) signed releases mitigate.

With per-agent permissions:

- **Programs of the same user** acting within an agent's grants (see the
  same-user sentence under "Trust assumptions").
- **Records are declarations.** The time, outcome and completeness of the
  decision records are the gateway's word; only the bundle bytes are
  signed.
- **Retroactive revocation.** A revocation published later makes earlier
  results INVALID when re-checked. That is the protocol's design, not a
  fault of the record.
- **Contact identifiers in clear.** Permissions name chats (phone numbers,
  group IDs) in clear, and so do evidence packs and `warded owner log
  export` files. None of them contains message text.
- **Whole-file rollback** of the database, and copies of it run elsewhere
  (above).

## Credential store notes per OS

- **macOS (Keychain).** Keychain items carry an access control list bound to
  the code signature of the binary that created them. Other applications must
  prompt you before reading the item. This binding is only meaningful for a
  **signed** binary: an unsigned or ad-hoc-signed build (for example from
  `go install`) gets a new identity on each rebuild, so macOS will prompt
  again after an upgrade, and the ACL offers less protection against a
  same-user process that impersonates it. Official signed and notarized
  releases are planned. A build **without cgo** can only reach the Keychain
  through `/usr/bin/security`, whose items any process of your user can read
  without a prompt; such a build refuses to use the Keychain unless you set
  `WARDED_ALLOW_INSECURE_KEYCHAIN=1` (and `warded status` then warns).
- **Linux (Secret Service, e.g. GNOME Keyring, KWallet).** Requires a running
  Secret Service provider. There is no per-application ACL: any process of
  your user can read unlocked secrets over D-Bus. On headless machines with no
  Secret Service, warded refuses to start rather than storing the key in
  plaintext.
- **Windows (Credential Manager).** Credentials are protected by DPAPI for
  your user account. There is no per-application ACL: any process running as
  your user can read them.
- **Per-agent permissions** add items next to the master key, with the same
  attributes and the same per-OS behaviour: `owner-key` (the owner
  identity, the head of its signing log and the permissions it revoked;
  for a `did:warded` owner, also the last key event of the identity),
  `owner-key-next` (for a `did:warded` owner held here, the next key while
  a rotation is in progress) and `agent-key:NAME` (one per agent). Outside
  the default data directory their names carry a hash of the directory. A
  new owner or agent key is always stored in an item that warded creates, never in
  one that is already there, whose access control list another program may
  have chosen. A command that updates the owner item first checks that it is
  the one it read; a program that replaces it between that check and the
  write is not detected.
  Each item holds at most 1900 bytes on every platform, which bounds the
  owner's unexpired permissions to 90 at a time (88 for a `did:warded`
  owner, whose item also names the identity and its last key event; a
  command that would exceed it is refused before signing). The owner items are read only by terminal
  commands; agent items by their relay and by the commands that act for
  the agent. `warded agent revoke` deletes the agent's item,
  `warded reset` deletes every agent item and keeps the owner item (and
  `owner-kel.json`) unless `--forget-owner` is given, so that a new setup
  keeps its revocations. Recovery codes are in no item: they are only
  written down by you.

## Logging and privacy

- Logs go to stderr only (stdout is reserved for MCP JSON-RPC).
- Logs never contain message bodies, keys, or raw JIDs/phone numbers;
  identifiers are replaced by a short HMAC under a key derived from the
  master key (phone numbers are too few to protect with a plain hash). The
  WhatsApp library's own log lines pass through a filter that replaces any
  JID or phone number before they are written.
- Audit entries store a keyed hash of the message text, never the text
  itself.
- Debug logging (`log_level = "debug"` in `config.toml`) enables more verbose protocol logs and
  prints a privacy warning; do not share debug logs publicly without
  reviewing them.
