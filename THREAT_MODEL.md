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

## Assets

| Asset                         | Why it matters                                                                   |
| ----------------------------- | -------------------------------------------------------------------------------- |
| WhatsApp device session keys  | Whoever holds them can read and send as you on WhatsApp until the device is unlinked. |
| Message history and contacts  | Private correspondence, phone numbers and names of third parties.                |
| The ability to send as you    | Impersonation, scams sent to your contacts, account bans.                        |
| The policy                    | Decides which chats the model can see and write to.                              |
| The master key                | Decrypts all of the above.                                                       |
| The audit log                 | Your record of what was sent and when the policy changed.                        |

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
