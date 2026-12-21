# warded-mcp profile 1

This is the authoritative description of what warded signs and checks when
[per-agent permissions](authority.md) are on: the profile `warded-mcp/1` of
Warded `warded/0.7` resource delegations and requests (RFC-0003 §7.8,
RFC-0007). The code is in `internal/profile`, `internal/chatid` and
`internal/gate`. A client that signs its own requests, instead of using
`warded agent run`, must follow it.

> An agent is a key: any program running as the same user can act within that agent's grants. Warded gives each agent least authority, expiry and revocation, not isolation from other software of the same user.

## Actions

| Action     | Tools                                             |
| ---------- | ------------------------------------------------- |
| `msg.read` | `list_chats`, `get_messages`, `search_messages`   |
| `msg.send` | `send_message`                                    |

There is no hierarchy between them: `msg.send` does not imply `msg.read`.
Actions of the agreement namespace are never used in resource delegations.

## Resources

A resource is `wa:<JID>`, where the JID is the canonical form of a chat:

- **Phone input:** `+`, spaces, `-`, `.` and brackets are ignored; 7 to 15
  digits, no leading 0. The result is `<digits>@s.whatsapp.net`.
- **JID input:** the server part is lowercased, `c.us` becomes
  `s.whatsapp.net`, and the device part is dropped.
- **Accepted servers:** `s.whatsapp.net` (phone-number users), `lid`
  (hidden-identity users) and `g.us` (groups). Status, broadcast lists and
  channels are refused.

These rules are exactly the gateway's own recipient parsing, which a
differential test pins: a permission names exactly the chat a tool call
reaches. (`warded policy` keeps its own, older rule of 6 to 15 digits.)

**Alias rule.** The same contact can be reached through a phone-number JID
and a hidden-identity (`lid`) JID. They are distinct resources. When you
grant a contact, the CLI lists both forms that warded's local identifier
map knows. A send whose recipient resolves to a form the permission does
not list is refused with `E_REQ_RECIPIENT`; `warded agent grant NAME
--refresh` adds forms that appeared since.

**Requests that name a resource:** `get_messages`, `search_messages` with a
chat, and `send_message`. **Set operations:** `list_chats` and
`search_messages` without a chat name no resource; they return only chats
that are both on the read allowlist and in the permission's resources. A
read target must already be in canonical form (`get_messages` on a
non-canonical JID is refused with `E_REQ_TOOL`), because the read tools use
the exact string.

## Delegations (what the owner signs)

One root delegation per action, from the owner to the agent's `did:key`:

- `actions`: `["msg.read"]` or `["msg.send"]`;
- `servers`: `[G]`, the gateway's `did:key`, derived from warded's master
  key;
- `resources`: the `wa:` identifiers, aliases included (at most 64 for a
  read permission);
- `delegate`: 0 (agents cannot delegate further);
- validity: from 5 minutes up to 7 days (send) or 30 days (read);
- `revocation`: `{"check": "status", "max_age": N}`, where `N` is the window
  by default (at least 60 s);
- with `--agreement`: `agreements: [V]` and `counterparties`: the
  agreement's other participant.

The owner is a `did:key`, or a `did:warded` identity (RFC-0002), either
held here ([a rotatable owner](authority.md#a-rotatable-owner)) or pinned
in DID-only mode. For a `did:warded` owner, every bundle the gateway
builds carries all the owner's key events it holds, and step 5 judges
each signature by them (RFC-0002 §7): the current key counts; a key that
a rotation replaced without declaring it compromised still counts
(`superseded`); a key declared compromised counts only for the
statements a rotation sealed (`sealed`), and anything else it signed is
INDETERMINATE (`E_KEY_COMPROMISED`); a key outside the identity's chain
is `E_KEY_UNKNOWN`. Rotations, migrations and recoveries add no field to
the delegations, the statuses or the requests: they are ordinary
`warded/0.7` objects.

## Requests (what the agent signs)

An RFC-0007 request per tool call, signed with the agent's key:

| Member       | Value                                                              |
| ------------ | ------------------------------------------------------------------ |
| `issuer`     | the agent's `did:key`                                              |
| `server`     | G                                                                  |
| `action`     | the tool's action                                                  |
| `resource`   | `wa:<JID>` of the chat, absent for set operations                  |
| `args`       | `ArgsDigest` of the arguments object (below)                       |
| `authority`  | the `delegation_id` of the permission it uses                      |
| `agreement`  | the agreement's version id, for a permission bound to one          |
| `nonce`      | 16 random bytes                                                    |
| `issued_at`, `expires_at` | `expires_at` is at most 300 s after `issued_at` (the relay uses 300 s) |

## Arguments objects

One per tool. The request signs its digest (`request.ArgsDigest`); the
bundle the gateway verifies does not disclose it (`args: "undisclosed"`).

| Tool              | Arguments object                                                        | Parameters not bound |
| ----------------- | ----------------------------------------------------------------------- | -------------------- |
| `list_chats`      | `{"tool":"list_chats"}`                                                 | `query` (a name filter, inside the permitted set), `limit` |
| `get_messages`    | `{"tool":"get_messages","chat":"<JID>"}`                                | `limit`, `before` (paging) |
| `search_messages` | `{"tool":"search_messages","chat":"<JID>"}` or `{"tool":"search_messages"}` | `query`, `limit` (the query may be private) |
| `send_message`    | `{"tool":"send_message","salt":"<b64url of 16 random bytes>","text":"<exact text>"}` | none |

The arguments object must survive a round trip through canonical JSON
(`warded-jcs-v1`); otherwise the call is refused with `E_REQ_ARGS`. For a
send, the digest binds the exact text and a random salt, so the message
text never appears in a request, a record or an evidence pack, and without
the salt the digest cannot be matched against guessed texts.

## MCP `_meta` keys

| Key                                    | Content |
| -------------------------------------- | ------- |
| `params._meta["dev.warded/request"]`   | the signed request envelope, as a JSON object (at most 8192 bytes once canonical) |
| `params._meta["dev.warded/args-salt"]` | b64url of the 16 salt bytes (sends only) |
| `result._meta["dev.warded/decision"]`  | `{"code": "OK" or a code, "request_id": …, "record_id": …}` (only when the checks are on) |

When the checks are off, `_meta` is not read at all.

## The check

The gateway builds the request bundle itself, from the envelope it
received and from what it holds: the permission the request names (only
delegations enrolled through the CLI, never anything from the call), the
statuses that revoke it or keep it fresh, key events and, for a bound
permission, the agreement. Then, in this order (the first failure wins):

| #  | Check | Code |
| -- | ----- | ---- |
| 1  | no request in `_meta` | `E_REQ_MISSING` |
| 2  | not a JSON object, not canonical JSON, or over 8192 bytes | `E_REQ_DECODE` |
| 3  | the permission data fails its integrity check | `E_REQ_INTERNAL` |
| 4  | more than 32 statuses would be needed | `E_REQ_STATUS_LIMIT` |
| 5  | `VerifyRequest(bundle, now)` is not VALID | the verifier's code (`E_SCOPE`, `E_REVOKED`, `E_AUTHORITY_EXPIRED`, `E_REVOCATION_STALE`, `E_REQUEST_EXPIRED`, `E_SIGNATURE`, `E_AGREEMENT`, …) |
| 6  | the chain's root is not the pinned owner | `E_REQ_OWNER` |
| 7  | the request is for another gateway | `E_REQ_SERVER` |
| 8  | the agent is not enrolled here, or is disabled | `E_REQ_AGENT` |
| 8b | you revoked the permission, or a consent delegation of its agreement, on this computer, and no signed status carries that revocation yet | `E_REQ_REVOKED` |
| 9  | the action or resource does not match the tool and its arguments | `E_REQ_TOOL` |
| 10 | the arguments do not match the signed digest | `E_REQ_ARGS` |
| 11 | the request was already used | `E_REQ_REPLAY` |

Only step 5 can authorize, and any internal error is a refusal
(`E_REQ_INTERNAL`), never VALID. Then the policy is checked as before.

A send is checked when it arrives (before any dialog: a refusal never
reaches you), again just before its dialog if it waited for another
dialog to close, and again with the full check just before it is sent,
after your approval. A refusal at that last check ends `NOT SENT` (for
example after a revoke while the dialog was open). A send with less than
60 s of request lifetime left is refused before any dialog
(`E_REQ_LIFETIME`). The dialog closes when the request expires: a request
that expires before you answer ends `NOT SENT (E_REQUEST_EXPIRED)` and is
not counted as a declined message. If you decline, it is a decline, even
as the request expires.

## Single use

Each request id is used once. The gateway records it before acting and
keeps it until 60 s after the request expires; a second presentation is
`E_REQ_REPLAY`. A request that expires no later than one already pruned
from that record is refused too. Every gateway instance on the same database shares
this record. A multi-step MCP confirmation (elicitation with a retry)
presents the same request again, bound to the pending confirmation. If
that retry is refused by the checks above (a revoke meanwhile, for
example), the request is used up and your answer recorded all the same:
an approval as `not_sent`, a decline as `declined`.

## Preview

In mode `preview` (`warded policy authority send|read preview`), the
check above runs where `require` runs it, and nothing acts on it. The
allowlists and the user's approval authorize every call, as in `off`.

- **One check per call.** A read is checked when it arrives, with steps 1
  to 11. A send is checked after it waits for the send lock, and only on
  its first presentation: a multi-step confirmation's retry, which carries
  the user's answer, is neither checked nor recorded. An allowed send is
  then checked against the alias rule (`E_REQ_RECIPIENT`) and the lifetime
  left (`E_REQ_LIFETIME`, under 60 s), and recorded once: just before its
  dialog, or when the call stops earlier.
- **Nothing is visible to the AI app.** The result, `isError`, `_meta`,
  `tools/list`, the instructions, the server's log and the point at which
  a call is refused are those of `off`, and so is the dialog. A model
  therefore learns nothing about the limits of its permissions.
- **Single use.** An allowed check uses the request up, in the same
  transaction as its record, and so does an `E_REQ_LIFETIME` check. Other
  checks use nothing. Presented again, a request checked as allowed is
  recorded `E_REQ_REPLAY`; presented under `require`, it is refused
  `E_REQ_REPLAY`.
- **Records.** Mode `preview`, phase `first`, outcome `observed`, and
  otherwise exactly what `require` would have recorded for the same check
  ([EVIDENCE.md](EVIDENCE.md)). A check that is not allowed also writes an
  `authority.preview` audit entry, with the detail of `authority.denied`.
  These share the cap of the refusals of `require` (30 a minute per agent,
  then one entry marked `capped=1`; the others are only counted); an allowed
  check is always recorded. What was only counted is reported as
  `suppressed=N` on the agent's first entry, in a later minute, of the same
  kind (`authority.denied` or `authority.preview`) for the same kind of call
  (a send, or any other call), so that the counts of `warded status` stay
  apart.
- **Failures never block.** If preview cannot check or record a call, the
  call runs as in `off`, `warded serve` logs the error, and an
  `authority.preview` entry counts it (`code=E_REQ_INTERNAL`, `unchecked=N`,
  at most one a minute) for `warded status`.

Preview has no second check before a dialog, no check just before a send,
and no check of a retry. It therefore does not report:

- the refusals that `require` makes after the user approved (`NOT SENT`,
  for example after a revoke while the dialog was open);
- retries;
- how `require` narrows the set operations (`list_chats`, and
  `search_messages` without a chat) to the permission's resources: their
  results stay those of the policy.

A build without preview refuses a policy that holds it ("invalid
per-agent permission mode"); it never reads it as `off` or `require`.

## Codes

Gateway codes (every other refusal carries the verifier's code):

| Code | Meaning |
| ---- | ------- |
| `E_REQ_MISSING` | no signed request, and the user requires one |
| `E_REQ_DECODE` | the attached request could not be read |
| `E_REQ_OWNER` | the permission was not signed by the pinned owner |
| `E_REQ_SERVER` | the request or its permission is for another gateway |
| `E_REQ_AGENT` | the agent is unknown here or disabled |
| `E_REQ_TOOL` | the request is for another tool, action or chat |
| `E_REQ_ARGS` | the request does not match the call's arguments |
| `E_REQ_REPLAY` | the request was already used |
| `E_REQ_INTERNAL` | the gateway could not check the permission |
| `E_REQ_RECIPIENT` | the recipient resolves to an identifier the permission does not list |
| `E_REQ_STATUS_LIMIT` | the permission needs more than 32 statuses |
| `E_REQ_LIFETIME` | the request expires too soon to ask the user |
| `E_REQ_REVOKED` | the permission (or a consent delegation of its agreement) was revoked here, and no signed status carries the revocation yet |

## Refusal text

Before anything was shown or sent:

```
NOT ALLOWED (<code>): <reason>. Nothing was sent and no confirmation was shown. Only the user can change this, from a terminal. Do not retry and do not run warded commands.
```

After the user approved, at the second check:

```
NOT SENT (<code>): <reason>. The user's approval could not be used. Nothing was sent. Do not retry.
```

Reasons are written for the user and never name a command (a test scans
them all), for example:

- `E_SCOPE`: "the user has not allowed assistant to message this chat";
- `E_REVOKED`: "the user revoked assistant's permission";
- `E_AUTHORITY_EXPIRED`: "assistant's permission ended at 10:00";
- `E_REVOCATION_STALE`: "the user's permission for assistant needs renewing by the user";
- `E_REQ_MISSING`: "this AI app did not send a signed request, and the user requires one".

A refusal before any prompt asks no human and does not count as a declined
message.

## Caps

| Constant | Value |
| -------- | ----- |
| Send permission window | 5 min to 7 days (`--for` required) |
| Read permission window | 5 min to 30 days |
| Permission freshness limit (`max_age`) | the window, lowerable, at least 60 s |
| Consent delegation window | `--for`, 7 days by default, at most 30 days |
| Consent delegation freshness limit | 7 days |
| Request lifetime | at most 300 s (the relay uses 300 s), plus 60 s clock allowance |
| Lifetime left before a prompt | at least 60 s |
| Request in `_meta` | at most 8192 bytes, canonical |
| Read set | at most 64 identifiers, aliases included |
| Pending confirmations | 32 in all, 4 per agent |
| Statuses in a request bundle | at most 32 |
| Key events of a `did:warded` owner held here | at most 128 and 512 KiB (warnings from 96 and 256 KiB) |
| Recovery codes of a state | 1 to 8, 1 to all of them needed (3 and 2 by default) |

## Records

When the checks are on (`require` or `preview`), every decision is recorded
as a `warded-mcp.decision` record next to the exact bundle bytes it was
verified on. See [EVIDENCE.md](EVIDENCE.md).
