# Decision records and evidence packs

When [per-agent permissions](authority.md) are on, warded records every
decision it makes on a signed request, next to the exact bytes it verified.
Anyone can later re-check those bytes with the reference verifiers of the
Warded protocol, without warded, its database or its keys.

This document describes the record format, the pack that `warded evidence
export` writes, how to check a pack, and what a record does and does not
establish.

## The record

`warded-mcp.decision`, version 1: one canonical JSON object
(`warded-jcs-v1`: strings and safe integers only), written once and never
changed.

```json
{"type":"warded-mcp.decision","version":1,
 "at":"2026-12-10T09:02:10Z",
 "gateway":"did:key:…","owner":"did:key:…",
 "agent":"did:key:…",
 "tool":"send_message","mode":"require",
 "phase":"pre-execute",
 "request_id":"sha256:…",
 "bundle_sha256":"…",
 "verdict":"VALID","error":null,"gateway_code":null,
 "outcome":"executed"}
```

| Member | Meaning |
| ------ | ------- |
| `at` | the gateway's clock when it decided, and the time it verified at |
| `gateway`, `owner` | this gateway's identity and the pinned owner, at that time |
| `agent` | the issuer the request names (`p.issuer`), or null if the request could not be read. Only a VALID verdict establishes that this key signed the request (RFC-0007 §8.9): on another verdict it is whoever the request claims to be from |
| `tool`, `mode` | the tool called; `mode` is `require`, or `preview` for a check that nothing acted on ([preview](authority.md#preview)) |
| `phase` | `first` (on arrival), `retry` (a confirmation's second round trip) or `pre-execute` (the second check of a send, after approval); always `first` in mode `preview` |
| `request_id` | the request's id, or null |
| `bundle_sha256` | lowercase hex SHA-256 of the exact bundle bytes verified, or null when no bundle was built |
| `verdict`, `error` | the verifier's result on those bytes at `at`, or null |
| `gateway_code` | the gateway's own refusal code (`E_REQ_…`), or null |
| `outcome` | `refused` (before any prompt), `pending`, `declined`, `not_sent` (approved, then refused at the second check or at the retry, or the request expired while you were asked) or `executed`; in mode `preview`, always `observed`: the decision did not affect the call, which ran under the rules of `off` whatever the verdict |

`observed` appears in mode `preview` and only there: a record that
combines them otherwise is reported INCONSISTENT. A preview record is
written once, when the call is checked, and never updated.

The record id is `canonical.HashRef("warded-mcp/v1/decision-id", record)`.
The `send.*` entries of the audit log name the record (`record=`): whether
a message was delivered lives in the HMAC-chained audit log, not in the
record.

The bundle bytes are stored once, keyed by their SHA-256, exactly as
verified. A send's salt is stored apart, in the encrypted database (not in
mode `preview`, which stores no salt). No record, bundle or pack ever
contains message text.

## Export

```sh
warded evidence export --out DIR [--since DUR] [--disclose-args RECORD_ID]... [--text-file FILE]
```

```
DIR/README.txt                  what the pack is and is not, and how to check it
DIR/pins.json                   {"owner": …, "gateway": …} pinned by this install
DIR/records/NNNN-<id>.json      the decision records, in order
DIR/bundles/<sha256>.json       the exact bundle bytes
DIR/audit.jsonl                 the matching send outcome entries
DIR/args/<id>.json              only with --disclose-args
```

Every export prints: *The pack names chats (phone numbers, group IDs) from
permissions and requests. It contains no message text.*

`--disclose-args RECORD_ID` (it asks for a terminal code) adds the
arguments object of that record: for a read, rebuilt from the request; for
a send, from the stored salt and the text of the message your account sent
in that chat (or `--text-file`), only when it matches the signed digest
exactly (never for a send recorded in mode `preview`: no salt is stored).
A send's arguments contain the message text: disclose them only on
purpose. A bundle with its `args` added verifies with
`args: "verified"` and an otherwise identical result.

## Check

```sh
warded evidence verify DIR [--owner DID] [--server DID] [--add-status FILE]...
```

1. For each record, the bundle's SHA-256 is compared with the record, then
   `VerifyRequest(bytes, record.at)` is run.
2. The verdict, the error code and the request id are compared with the
   record, then the result's owner and server with the pins (or with
   `--owner` and `--server`). A result compared with no owner is labelled
   so.
3. A timeline is printed, one line per record, with `reproduced` or
   `NOT REPRODUCED` and the reason. A preview record shows what `require`
   would have done (`preview: would allow`, `preview: would refuse
   (E_SCOPE)`); a record whose mode and outcome contradict each other is
   `INCONSISTENT`.
4. The exact commands of both reference verifiers are printed for each
   bundle.
5. `--add-status FILE` adds statuses (for example a revocation published
   later) to every bundle and checks again. That part is labelled
   *retroactive check: not what the gateway held at the time*.

Exit status: 0 when everything is reproduced and pinned; 1 when something
is not reproduced (a hash, a verdict or a code differs, or a file is
unreadable) or a record is inconsistent; 3 when an executed record's owner
or server differs from the pins, as with `warded-verify`. A preview record
never gives 3: nothing was executed on its decision.

The reference verifiers, run in the pack's directory:

```sh
warded-verify verify-request --at <at> --owner <owner> --server <gateway> bundles/<sha256>.json
node interop/ts-verifier/src/cli.ts verify-request --at <at> --owner <owner> --server <gateway> bundles/<sha256>.json
```

`warded-verify` is `github.com/wardedhq/warded/protocol/cmd/warded-verify`,
from the protocol module that `go.mod` pins:

```sh
go run github.com/wardedhq/warded/protocol/cmd/warded-verify verify-request --at … bundles/<sha256>.json
```

The TypeScript verifier is an independent implementation in the
[wardedhq/warded](https://github.com/wardedhq/warded) repository
(`interop/ts-verifier`, Node 24 or later).

## What a record establishes, and what it does not

A record ties a decision to signed bytes. Re-running the verifier on those
bytes at the record's time reproduces the verdict. A VALID verdict means
the request was signed by that agent's key, for that tool call, under a
permission signed by that owner for that gateway. Another verdict says why
the bytes do not establish that; the record's `agent` is then only the
issuer the request names.

It does not establish:

- **Time, outcome or completeness.** `at`, `outcome` and the set of records
  are the gateway's declarations; nobody signs them. A pack can leave
  records out.
- **That the gateway acted on its decision, or executed a request only
  once.** A record says what the gateway decided; it does not show that
  the gateway then did what it decided. Single use rests on the gateway's
  own records, which no verifier can check (RFC-0007 §11.8, §12.3).
- **What happened next.** Delivery is in the audit log, which is also a
  declaration of this install.
- **That a preview record was enforced.** Records with mode `preview`
  were not enforced: the call ran under the rules of `off` whatever the
  verdict.
- **Which program used the key.**

  > An agent is a key: any program running as the same user can act within that agent's grants. Warded gives each agent least authority, expiry and revocation, not isolation from other software of the same user.

- **That a result still holds.** Revocation is retroactive: a status
  revoking the permission, added later, makes the same bundle INVALID
  `E_REVOKED`, even at the record's time. That is what `--add-status`
  shows.
- **The owner's later key events.** For a `did:warded` owner, a bundle
  carries the key events the gateway held when it decided. A later
  rotation that declares the signing key compromised, without sealing the
  permission, makes the bundle INDETERMINATE `E_KEY_COMPROMISED` for a
  verifier given the newer events (`warded-verify keys merge` adds them
  to a bundle). If the rotation sealed the permission (`owner rotate`, by
  default), the bundle is INDETERMINATE `E_REVOCATION_STALE` instead: the
  permission still counts, but the status that kept it fresh was signed by
  the old key and is not sealed. Only `--soft` and `--keep-key`, which
  declare no key compromised, leave it VALID. Keep the pack as it was
  exported: with its own key events, it verifies as recorded. The record's
  `owner` names the identity, not the key: `owner-kel.json`, or
  `warded owner kel export`, gives the events.

Every check ends with: *Times, outcomes and completeness are the gateway's
declarations; only the bundle bytes are signed. A revocation added later
can make these results INVALID.*

Anyone can edit a copy of a pack. Signed objects cannot be changed
unnoticed: an edited bundle no longer matches its record's hash, and once
stored under a new hash, a change inside a request, a delegation or a
status breaks its signature; a record whose verdict, code or request id is
edited no longer matches what the verifier reproduces (and its id no
longer matches its file name). What is not signed can be changed without
trace: times, outcomes, which records are included, and which statuses a
bundle carries: a bundle stripped of its revoking status can verify as
VALID (within the permission's freshness limit), and adding the status
back with `--add-status` makes it INVALID again. The
[offline demo](demo.md) shows three edits being detected.
