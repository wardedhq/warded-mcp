# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub Security Advisories:

**https://github.com/wardedhq/warded-mcp/security/advisories/new**

Do not open a public issue, pull request or discussion for a security problem.

Please include:

- the affected version or commit (`warded version` if available),
- your OS and MCP client,
- a description of the issue and its impact,
- steps to reproduce or a proof of concept.

Never include real phone numbers, message content, keys or database files in a
report. Use fake data (for example `15550000001`).

We aim to acknowledge reports within 7 days and to agree on a disclosure
timeline with you. We are happy to credit reporters in the advisory unless you
prefer to stay anonymous.

## Supported versions

warded is pre-1.0. Only the latest release (and the `main` branch) receives
security fixes.

| Version        | Supported |
| -------------- | --------- |
| latest release | yes       |
| `main`         | yes       |
| older releases | no        |

## Scope

Vulnerabilities in the Warded protocol, its specification or its verifiers
are reported to [wardedhq/warded](https://github.com/wardedhq/warded/security/advisories/new).

In scope here: anything that breaks a guarantee described
in [README.md](README.md) or [THREAT_MODEL.md](THREAT_MODEL.md),
for example:

- a message sent without explicit human confirmation, or with text or a
  recipient different from what was approved;
- a confirmation that succeeds on decline, timeout or error (fail-open);
- the model reading a chat outside the read allowlist, or sending to a chat
  outside the write allowlist;
- any way for an MCP tool call to read or change the policy;
- message bodies, keys or raw JIDs/phone numbers appearing in logs;
- plaintext data or keys written to disk;
- audit log tampering (other than tail truncation, a documented limitation)
  that `Verify` does not detect;
- presence or read receipts being sent;
- anything written to stdout other than MCP JSON-RPC;
- untrusted-content delimiters that third-party text can close or forge.

With per-agent permissions turned on (`warded policy authority … require`),
also:

- an operation executed without a VALID result from the protocol verifier,
  or with an owner or server that differs from the pinned ones;
- a request bundle assembled from caller input (anything in the call other
  than the signed request itself);
- a signed request executed twice;
- a confirmation prompt shown for a request that is refused;
- the owner key, the next owner key (`owner-key-next`) or a recovery code
  loaded by `warded serve` or by `warded agent run`;
- a recovery code of a `did:warded` owner held here written anywhere
  (terminal, database, audit log, files) outside the system dialogs of a
  default build;
- two rotations of one state signed by the gateway (a fork of its own
  making), or a signature with a key that is not the current key of the
  owner's key events;
- any MCP path that obtains, changes, enrolls or revokes a permission, a
  status, an agreement or a key event;
- message text in a decision record, a request bundle or an evidence pack.

Out of scope:

- limitations documented in THREAT_MODEL.md (same-user malware, credential
  stores without per-app ACL on Linux/Windows, auto-approved elicitation in
  the MCP client, audit tail truncation, WhatsApp account bans);
- a language model following injected instructions *within* the permissions
  you granted it, when the human confirmation still worked as designed;
- vulnerabilities in whatsmeow, the MCP Go SDK or other dependencies; please
  report those upstream (we still appreciate a heads-up);
- issues requiring a modified build of warded;
- the limits of per-agent permissions documented in THREAT_MODEL.md and
  [docs/authority.md](docs/authority.md): programs running as the same
  user acting within an agent's grants, records being the gateway's
  declarations, retroactive revocation, chat identifiers in permissions
  and packs, whole-file rollback of the database, a `did:key` owner's
  lack of rotation, and, for a `did:warded` owner, recovery codes typed on
  a compromised computer, a consistent restore of the whole machine, and
  the statements a stolen key can still sign for whoever lacks the newer
  key events.
