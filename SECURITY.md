# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub Security Advisories:

**https://github.com/wardedhq/warded/security/advisories/new**

Do not open a public issue, pull request or discussion for a security problem.

Please include:

- the affected version or commit (`warded version` if available),
- for the gateway: your OS and MCP client,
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

In scope for the Warded protocol (`spec/`, `protocol/`, `interop/`,
`testvectors/`):

- any input for which a conforming verifier returns `VALID` when the
  specification requires `INVALID` or `INDETERMINATE` (forged or misbound
  consent; from M2, authority that was not granted or a missed
  revocation);
- any input on which the Go and TypeScript verifiers disagree;
- a crash, hang or unbounded resource use of a verifier on any input.

In scope for the WhatsApp gateway: anything that breaks a guarantee described
in [docs/gateway.md](docs/gateway.md) or [THREAT_MODEL.md](THREAT_MODEL.md),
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

Out of scope:

- limitations documented in THREAT_MODEL.md (same-user malware, credential
  stores without per-app ACL on Linux/Windows, auto-approved elicitation in
  the MCP client, audit tail truncation, WhatsApp account bans);
- a language model following injected instructions *within* the permissions
  you granted it, when the human confirmation still worked as designed;
- vulnerabilities in whatsmeow, the MCP Go SDK or other dependencies; please
  report those upstream (we still appreciate a heads-up);
- issues requiring a modified build of warded.
