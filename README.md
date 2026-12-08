# warded gateway — WhatsApp MCP server

**The WhatsApp MCP server you can actually trust.**

> warded gateway is the first resource server of
> [Warded](https://github.com/wardedhq/warded), an open protocol for
> verifiable cooperation between humans, organizations and AI agents
> (signed agreements, delegated consent, revocation, negotiation). Warded
> milestone M5 will make the gateway check Warded authority and its
> revocation before acting, on top of its local policy and human
> confirmation.

warded lets an AI assistant (Claude Code, Claude Desktop, Cursor, any MCP
client) read the WhatsApp chats you choose, and send messages only after you
approve each one. It is a single Go binary that talks MCP over stdio. It opens
no ports, keeps everything encrypted on disk, and is read-only until you say
otherwise.

<!-- TODO: demo GIF (setup -> policy -> agent drafts a reply -> confirmation dialog) -->

> warded is an independent open-source project. It is not affiliated with,
> endorsed by, or sponsored by Meta Platforms, Inc. or WhatsApp LLC.
> "WhatsApp" is a trademark of its owner and is used here only to describe
> what the software interoperates with.

---

## ⚠️ Read this first

- **Unofficial protocol.** warded connects as a *linked device* using
  [whatsmeow](https://github.com/tulir/whatsmeow), a reverse-engineered
  implementation of the WhatsApp Web multi-device protocol. It is not an
  official API.
- **Terms of Service and ban risk.** Automated or unofficial clients may
  violate WhatsApp's Terms of Service. Your account could be restricted or
  banned. Use an account you can afford to lose, and do not use warded for
  bulk or unsolicited messaging.
- **Your AI provider sees what the model reads.** Every message the model reads
  through warded is sent to your AI provider (Anthropic, OpenAI, ...) as part
  of the conversation. Only allow chats you are comfortable sharing, and think
  about the people on the other side of those chats.
- **Incoming messages are untrusted.** Anyone who can message you can try to
  manipulate the model (prompt injection). warded labels that text, keeps the
  policy out of the model's reach and makes you approve every send, but it
  cannot make a model immune to manipulation.

---

## Why warded

Most WhatsApp MCP servers were built as quick demos. warded is built for
people who want to keep using it.

|                              | Typical WhatsApp MCP server            | warded                                                        |
| ---------------------------- | -------------------------------------- | ------------------------------------------------------------- |
| Network exposure             | Local HTTP bridge, open ports, webhooks | stdio only: no listening ports, no webhooks                  |
| Data at rest                 | Plaintext SQLite (session + messages)  | Encrypted SQLite (AES-256-XTS), key in the OS keychain       |
| Sending                      | The model sends whatever it wants      | Off by default; every message approved by you                |
| Which chats the model sees   | All of them                            | Only chats you allowlist (per chat, read and write separate) |
| Who can change the rules     | Often the model, via tools             | Only you, via the CLI; no MCP tool touches the policy        |
| Runtimes                     | Two (e.g. Go bridge + Python server)   | One static Go binary                                         |
| Presence / read receipts     | Sent                                   | Never sent                                                    |
| Audit trail                  | None                                   | HMAC-chained audit log of sends and policy changes            |
| Telemetry                    | Varies                                 | None                                                          |

## Features

- **stdio only.** No HTTP server, no ports, no webhooks, no cloud component.
- **Read-only by default.** Sending must be switched on explicitly, and then
  only to allowlisted chats.
- **Per-chat allowlists** for reading and writing, stored in the encrypted
  database and changeable only from the `warded policy` CLI.
- **Human confirmation for every outgoing message**, through MCP elicitation
  or a native OS dialog with a code to retype. Fails closed.
- **Rate limits** on confirmed sends (default 10/hour, 30/day).
- **Untrusted-content labelling.** Message bodies, names, captions and file
  names are wrapped so the model can tell them apart from instructions.
- **Encrypted storage.** One SQLite database (session, messages, policy,
  audit log) encrypted with the AES-256-XTS VFS; no cgo needed on Linux/Windows.
  The master key lives in the OS credential store and never in a file.
- **HMAC-chained audit log** of sends, refusals, policy changes and pairing.
- **Quiet on the wire.** Never sends "online" presence or read receipts; no
  link previews.
- **Private logs.** Logs go to stderr only and never contain message bodies,
  keys or raw phone numbers/JIDs.
- **Retention.** Optionally purge messages older than N days.
- **No telemetry.** warded contacts WhatsApp's servers and nothing else.

## Install

```sh
go install github.com/wardedhq/gateway/cmd/warded@latest
```

Requires Go (see `go.mod` for the version). On macOS the build uses cgo for
Keychain access, so Xcode Command Line Tools must be installed.

Coming soon:

- Homebrew: `brew install wardedhq/tap/warded`
- Signed release binaries (cosign keyless signatures, SBOMs) on the
  [Releases](https://github.com/wardedhq/gateway/releases) page

## Quick start

**1. Link warded to your phone** (in a real terminal):

```sh
warded setup
```

Scan the QR code from WhatsApp > Settings > Linked devices > Link a device.
warded creates the master key in your OS keychain and the encrypted database.

**2. Find the chats you want to expose:**

```sh
warded chats
```

**3. Allow the model to read them** (nothing is readable by default):

```sh
warded policy allow-read 15550000001@s.whatsapp.net
warded policy show
```

Optionally allow sending to a chat (every message still needs your approval):

```sh
warded policy write on
warded policy allow-write 15550000001@s.whatsapp.net
```

**4. Add warded to your MCP client.**

Claude Code:

```sh
claude mcp add warded -- warded serve
```

Claude Desktop (`claude_desktop_config.json`) or Cursor (`~/.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "warded": {
      "command": "warded",
      "args": ["serve"]
    }
  }
}
```

If the client cannot find `warded`, use the absolute path printed by
`which warded` (usually `~/go/bin/warded`).

## Policy reference

The policy is stored in the encrypted database. It can only be changed from
this CLI; the model has no tool to read or change it. Changes apply to a
running server without a restart.

| Command                                         | Effect                                                                                       |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `warded policy show`                            | Print the current policy.                                                                    |
| `warded policy write on\|off`                   | Enable or disable sending entirely. Default `off` (read-only).                               |
| `warded policy read-all on\|off`                | Expose every chat to the model. Default `off`. Not recommended.                              |
| `warded policy allow-read <jid>`                | Let the model read this chat.                                                                |
| `warded policy deny-read <jid>`                 | Remove a chat from the read allowlist.                                                       |
| `warded policy allow-write <jid>`               | Let the model propose messages to this chat. There is no "write to all".                     |
| `warded policy deny-write <jid>`                | Remove a chat from the write allowlist.                                                      |
| `warded policy confirm auto\|elicitation\|os-dialog` | How sends are confirmed. Default `auto` (elicitation if the client supports it, else OS dialog). |
| `warded policy limits <per-hour> <per-day>`     | Cap confirmed sends. Default `10 30`.                                                        |
| `warded policy retention <days>`                | Delete stored messages older than `<days>`. `0` keeps everything.                            |

A `<jid>` is a chat identifier as listed by `warded chats`, for example
`15550000001@s.whatsapp.net` for a direct chat or `...@g.us` for a group. For
direct chats a phone number in international format is also accepted.

Every policy change is recorded in the audit log.

## How confirmation works

When the model calls `send_message`, warded first checks the policy (sending
enabled, recipient allowlisted, rate limit not reached). Then it asks **you**:

- **MCP elicitation** (`confirm elicitation`, or `auto` when the client
  supports it): your MCP client shows the recipient, phone number and full
  text, and you must explicitly accept.
- **OS dialog** (`confirm os-dialog`, or `auto` without elicitation): a native
  dialog shows the same summary plus a short random code. You approve by
  retyping the code, so a stray click or keypress is not enough.

Guarantees:

- **Fail closed.** Decline, cancel, timeout (3 minutes), error, or no
  available channel all mean *not sent*. A refusal is never retried on
  another channel.
- **What you approve is what is sent.** The approved text is hashed and checked
  again at send time; the WhatsApp layer only accepts an approved draft.

Honest limits:

- **Elicitation is shown by your MCP client.** A client configured to
  auto-approve elicitations (for example through hooks or an "always allow"
  setting) removes the human from the loop. If that worries you, use
  `warded policy confirm os-dialog`.
- **Same-user agents weaken everything.** An agent that also has computer use,
  or a shell running as your user, could click the dialog, read the code from
  the screen, or run `warded policy` itself. warded protects against a model
  that only has warded's MCP tools; it does not sandbox your machine.

## MCP tools

| Tool              | Description                                                                                         | Requires                          |
| ----------------- | --------------------------------------------------------------------------------------------------- | --------------------------------- |
| `list_chats`      | List readable chats, most recent first, optionally filtered by name.                                | Read allowlist (or `read-all on`) |
| `get_messages`    | Fetch messages of one readable chat, newest first, with paging.                                     | Chat in read allowlist            |
| `search_messages` | Full-text search across readable chats.                                                             | Read allowlist                    |
| `send_message`    | Propose a text message. Sent only after policy checks and your explicit confirmation.               | `write on`, chat in write allowlist, confirmation |

There is deliberately no tool to change the policy, pair devices, export data
or download media. Third-party text in results is wrapped in
`<untrusted_content>` blocks with a notice telling the model to treat it as
data.

## Security model

In short: the model is treated as untrusted and possibly manipulated by
incoming messages. The policy, the confirmation step and the encryption key
are all outside its reach. The local user account is trusted.

Read [THREAT_MODEL.md](THREAT_MODEL.md) for assets, adversaries, what warded
defends against and what it does not. Report vulnerabilities privately as
described in [SECURITY.md](SECURITY.md).

## Data locations

| Platform | Directory                                        |
| -------- | ------------------------------------------------ |
| macOS    | `~/Library/Application Support/warded/`          |
| Linux    | `$XDG_CONFIG_HOME/warded/` (default `~/.config/warded/`) |
| Windows  | `%AppData%\warded\`                              |

Set `WARDED_HOME` to use another directory. Contents:

- `config.toml`: non-sensitive settings
- `data/warded.db`: encrypted database (WhatsApp session, messages, policy,
  audit log)
- `data/warded.lock`: single-instance lock

The master key is stored in the OS credential store (macOS Keychain, Linux
Secret Service, Windows Credential Manager) under service `dev.warded`. warded
refuses to run rather than fall back to a plaintext key.

## Uninstall

```sh
warded logout   # unlink the device on WhatsApp and delete the local session
warded reset    # delete the encrypted database and the keychain entry
rm "$(which warded)"
```

You can also remove the device from your phone under Linked devices.

## License

The gateway is GPL-3.0-or-later. See [LICENSE](LICENSE). The Warded
protocol, its specification and test vectors live in
[wardedhq/warded](https://github.com/wardedhq/warded) under permissive
licenses.

warded links [whatsmeow](https://github.com/tulir/whatsmeow), which depends on
libsignal (GPL-3.0), so the combined work must be distributed under GPL-3.0.

## Credits

- [whatsmeow](https://github.com/tulir/whatsmeow) by Tulir Asokan, which does
  the hard work of speaking the WhatsApp multi-device protocol.
- [MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk) by the Model
  Context Protocol maintainers.
- [ncruces/go-sqlite3](https://github.com/ncruces/go-sqlite3) for cgo-free,
  encrypted SQLite.

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md).
