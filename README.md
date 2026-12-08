# Warded

**An open protocol for sovereign digital cooperation between humans,
organizations, applications and AI agents.**

> Warded does not decide whom you should trust. Warded gives you the means to
> decide what you can trust, verify what others claim, and cooperate without
> surrendering your sovereignty.

Warded is a common, verifiable language for cooperation. With it, independent
actors can identify themselves, delegate bounded authority, negotiate, agree,
and revoke, and anyone can check the result. No common Warded server is
needed, and no provider owns the protocol.

> **Status: early, pre-release.** The specification is a draft
> (`warded/0.4`, which supersedes `warded/0.3`, `warded/0.2` and
> `warded/0.1`; an older bundle is reported as `E_UNSUPPORTED_SPEC`, see
> [RFC-0004 §14](spec/RFC-0004-agreements.md)). Milestones M1 (signed
> multi-party agreements), M2 (delegated consent and verifiable
> revocation) and M3 (autonomous negotiation,
> [RFC-0005](spec/RFC-0005-negotiation.md)) are specified and implemented
> by two independent verifiers that agree on every shared test vector; the
> M2 and M3 designs ([ADR-0005](spec/adr/ADR-0005-delegation-and-revocation.md),
> [ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md)) are
> *Accepted*. Milestone M4 (dependencies, conflicts and amendments) is in
> design. Nothing here is ready for production
> signatures yet; see [Roadmap](#roadmap) and
> [Open decisions](#open-decisions).

---

## Why

Today, digital cooperation relies on centralized platforms, proprietary
identity systems, isolated permission models and implicit trust. This matters
more as AI agents act for people and organizations. When an agent acts, it
should be possible to check:

- **who** agreed to **what**, in which role, on which exact text;
- **whose authority** the agent used, and whether that authority was real,
  bounded and still unrevoked;
- all of the above **without asking a central service**, and with the same
  answer whoever does the checking.

The most important rule of the project:

**An actor may request authority. It must never assume authority.**

## Core ideas

- **The agreement is the unit of cooperation.** An agreement is a structured,
  signed expression of cooperation between two or more actors: participants,
  roles, intent, commitments, validity. It is not automatically a legal
  contract.
- **Agreements are created by their participants' signatures, not by a
  server.** An agreement version is accepted at the moment the last required
  consent exists. Every verifier computes the same identifier and the same
  result from the same bytes.
- **Everything is verifiable offline.** A verifier takes a bundle and a
  verification time, and nothing else: no clock, no network, no registry.
- **Three verdicts, never two.**
  - `VALID`: established from the evidence.
  - `INVALID`: something is wrong, permanently.
  - `INDETERMINATE`: nothing wrong was found, but the evidence is not enough.

  Anything other than `VALID` means "not established".
- **A signature is not authority.** A key signing something proves that the
  key signed it. Acting for someone else requires an explicit, verifiable
  delegation, and delegation can never amplify authority (milestone M2).
- **Revocation freshness is explicit.** Every result says what revocation
  evidence it relied on: `key_revocation` (identity-key revocation, always
  `"unsupported"` until M2b) and `delegation_revocation` (`"none"`,
  `"fresh"` or `"unchecked"`), with the issue time of the status relied on
  for each delegation link.
- **The resource owner still decides.** A valid agreement is an input to an
  access-control decision, never a replacement for it. The system that
  controls a resource keeps enforcing its own rules.
- **Independence by default.** A new agreement inherits nothing from the
  agreements it came from. Changing an agreement creates a new immutable
  version, and existing agreements are never modified silently.

### What Warded is not

It is not a platform, an identity provider, an authorization service, a
blockchain, a DAO or a token. Some of these may become optional components
later (for example a shared revocation registry). The protocol must work
without them.

## Principles

These principles constrain every technical decision. They are described in
full in [docs/PROJECT_HANDOFF.md](docs/PROJECT_HANDOFF.md) §3:

- Sovereignty
- Explicit consent
- Least authority
- Revocability
- Verifiability
- Privacy by design
- Pluralism
- Interoperability
- Open infrastructure
- Neutral governance
- Constitutional integrity
- Negotiated cooperation

## What works today (M1 to M3)

- **Strict canonical JSON** ([RFC-0006](spec/RFC-0006-canonical-json-and-signatures.md)).
  RFC 8785 (JCS) with a strict input profile: UTF-8 only, duplicate keys
  rejected, safe integers only, no Unicode normalization, size and depth
  limits, and a deterministic error code for every rejection.
- **Strict Ed25519 signatures** with domain separation. Non-canonical and
  small-order encodings are rejected, and the edge cases where libraries
  disagree are pinned by test vectors.
- **Self-certifying identities** ([RFC-0002](spec/RFC-0002-identity.md)):
  `did:key` Ed25519, resolved without any network.
- **Agreements and consents** ([RFC-0004](spec/RFC-0004-agreements.md)):
  - content-derived identifiers;
  - consents bound to one exact version and one exact role;
  - a fully specified validation algorithm and result object.
- **Delegated consent and verifiable revocation**
  ([RFC-0003](spec/RFC-0003-delegation-and-revocation.md)):
  - an agent consents for a participant only through a signed delegation
    chain (at most 8 links) that can never amplify authority (actions,
    roles, agreements, counterparties, commitments, validity);
  - revocation statuses signed by the delegator: a revoked link makes the
    consent INVALID, and a link with `check: "status"` needs a status
    listing it as active within `max_age` of the verification time;
  - the chain check (VerifyChain) is a named procedure, reusable by any
    system that needs to check consent authority.
- **Autonomous negotiation** ([RFC-0005](spec/RFC-0005-negotiation.md)):
  - a negotiation is an append-only graph of signed events (`join`,
    `propose`, `invite`, `reject`, `withdraw`), and its state is a pure
    function of the events held, whatever their order;
  - admission is open but consent-based: a newcomer needs an invitation
    from a member and its own signed `join`;
  - only the participants' own consents (RFC-0004, possibly delegated)
    create an agreement; each outcome is an independent agreement that
    stays verifiable without the negotiation, and existing agreements
    are never modified;
  - an authentic event that breaks a negotiation rule is recorded as
    inert, so no member can poison the shared record;
  - each proposed agreement is reported per candidate (ACCEPTED,
    UNATTRIBUTED, WITHDRAWN, REJECTED, PENDING): a VALID negotiation does
    not mean an accepted agreement, a complete record or the absence of
    conflicts.
- **Two independent verifiers.**
  - Go: [`protocol/`](protocol/), standard library only.
  - TypeScript: [`interop/ts-verifier/`](interop/ts-verifier/), written from
    the specification alone, without reading the Go code.
- **Shared test vectors** ([`testvectors/`](testvectors/)): 560
  positive, negative and adversarial cases (117 canonicalization, 305
  agreement, delegation and revocation, 138 negotiation). The two
  implementations agree on all of them, and CI checks this on every protocol change.

### Try it

```sh
# Go verifier
cd protocol
go run ./cmd/warded-verify verify --at 2026-12-08T12:00:00Z \
  ../testvectors/agreement/002-valid-mvp-four-actors/bundle.json

# TypeScript verifier (Node.js 24+, no dependencies)
cd ../interop/ts-verifier
node src/cli.ts verify --at 2026-12-08T12:00:00Z \
  ../../testvectors/agreement/002-valid-mvp-four-actors/bundle.json
```

Both print the same result and exit with 0 (VALID), 1 (INVALID) or 2
(INDETERMINATE):

```json
{"verdict":"VALID","error":null,"agreement_id":"sha256:cb4eb6ea…","version_id":"sha256:cb4eb6ea…","state":"ACCEPTED","missing_consents":[],"window":"WITHIN_VALIDITY","key_revocation":"unsupported","delegation_revocation":"none","authority":[]}
```

A negotiation bundle (RFC-0005) is verified with `verify-negotiation`, which
takes the same arguments and exit codes:

```sh
node src/cli.ts verify-negotiation --at 2026-12-08T12:00:00Z \
  ../../testvectors/negotiation/001-mvp-resolved-self-signed/negotiation.json
```

To run the whole cross-implementation check:

```sh
(cd protocol && go build -o /tmp/warded-verify ./cmd/warded-verify)
node interop/conformance.mjs /tmp/warded-verify
```

## Roadmap

The order is deliberate: verify locally first, network last.

| Milestone | Content | Status |
|---|---|---|
| **M1** | Canonical JSON, signature profile, identities, signed multi-party agreements, two independent verifiers, shared vectors | Done |
| **M2** | Delegated authority: an agent consents for someone only through a verifiable, attenuating delegation chain; verifiable revocation with explicit freshness ([RFC-0003](spec/RFC-0003-delegation-and-revocation.md)) | Done: specified and implemented in both verifiers; design ([ADR-0005](spec/adr/ADR-0005-delegation-and-revocation.md)) Accepted |
| M2b | Identity key rotation and recovery | Needs a decision |
| **M3** | Negotiation as an append-only signed event graph with deterministic state; open but consent-based admission; independent new agreements ([RFC-0005](spec/RFC-0005-negotiation.md)) | Done: specified (`warded/0.4`) and implemented in both verifiers; design ([ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md)) Accepted |
| **M4** | Explicit dependencies and conflicts; resolution only with the consent of affected actors; amendments (agreement versions 2 and later) | In progress: design |
| M3.1 | Agents in negotiations: a negotiation-scoped delegation caveat, so an agent can sign negotiation events for its principal | Planned |
| **M5** | The WhatsApp gateway as reference resource server: it checks resource capabilities (an existing system, UCAN as reference candidate, [ADR-0006](spec/adr/ADR-0006-warded-ucan-boundary.md)) and their revocation before acting, on top of its local policy and human confirmation | Planned |
| Later | Evidence and lifecycle events, HTTP and MCP adapters, full SDKs, then an optional shared registry | Not started |

The end goal of the first MVP: two independent implementations verify a
complete scenario without any central server. In that scenario, Alice, her
agent and Bob agree; Charlie is invited and accepts a new independent
agreement; a conflict is declared and resolved with the consent of the
affected parties; Alice revokes a capability and the operations that needed
it stop.

## Repository layout

| Path | What | License |
|---|---|---|
| [`spec/`](spec/) | Normative specifications (RFCs) and architecture decisions (ADRs) | CC-BY-4.0 |
| [`protocol/`](protocol/) | Go reference implementation, independent module `github.com/wardedhq/warded/protocol` with no dependencies | Apache-2.0 |
| [`interop/`](interop/) | Independent TypeScript verifier and cross-implementation conformance runner | Apache-2.0 |
| [`testvectors/`](testvectors/) | Shared conformance vectors | CC0-1.0 |
| [`cmd/`](cmd/), [`internal/`](internal/) | The WhatsApp gateway (see below) | GPL-3.0-or-later |
| [`docs/`](docs/) | Project handoff (vision, invariants, backlog) and gateway guide | GPL-3.0-or-later (root `LICENSE`) |

Each component has its own license file; [LICENSING.md](LICENSING.md)
explains why. Implementers can use the protocol code and the specifications
freely; the GPL applies only to the gateway and the other root-level files,
because the gateway links libsignal.

## The WhatsApp gateway

The repository also contains **warded gateway**, a WhatsApp MCP server that
lets an AI assistant read the chats you choose and send messages only after
you approve each one. It is the first concrete *resource server* for Warded:

- the model never sees or changes the policy;
- every send is confirmed by a human;
- storage is encrypted;
- an audit log records sends and policy changes.

Milestone M5 will make the gateway check resource capabilities and their
revocation too (UCAN as reference candidate, see
[ADR-0006](spec/adr/ADR-0006-warded-ucan-boundary.md)).

```sh
go install github.com/wardedhq/warded/cmd/warded@latest
```

Full guide: [docs/gateway.md](docs/gateway.md). Threat model:
[THREAT_MODEL.md](THREAT_MODEL.md).

> The gateway uses an unofficial WhatsApp protocol implementation and may put
> the account at risk. warded is an independent open-source project, not
> affiliated with, endorsed by or sponsored by Meta Platforms, Inc. or
> WhatsApp LLC.

## Open decisions

The handoff (§18) asks for foundational questions to be decided explicitly
rather than silently. Among the open ones (full list in
[spec/README.md](spec/README.md#open-questions-carried-forward)):

- **Signature, hash and identifier profile**
  ([ADR-0004](spec/adr/ADR-0004-signature-profile.md), *Proposed*), notably
  the domain-separation prefix and `did:key` as the only identity type for
  `warded/0.4`.
- **Durable delegated consent**: delegated consents stay retroactively
  revocable until Warded can prove time (for example a countersigned
  consent receipt); deferred to the evidence work
  ([ADR-0005](spec/adr/ADR-0005-delegation-and-revocation.md),
  [ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md), both
  *Accepted*).
- **Agents in negotiations**: in M3 agents act only through delegated
  consent; signing negotiation events for a principal needs a
  negotiation-scoped delegation caveat (M3.1)
  ([ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md), decision D5).
- **Resource capabilities for M5**: UCAN or Biscuit, decided by the M5 ADR
  (the boundary itself is settled:
  [ADR-0006](spec/adr/ADR-0006-warded-ucan-boundary.md), *Accepted*,
  keeps consent authority native).
- **Identity rotation, recovery and key compromise** (M2b): KERI-style
  pre-rotation, a web-anchored DID, or something else; and how historical
  signatures are judged after a compromise.
- **Repository layout**: whether the gateway moves under `gateway/`
  ([ADR-0002](spec/adr/ADR-0002-repository-layout.md)).
- **M4, in design:** amendment consent rules, dependency invalidation
  semantics and conflict detection boundaries; the options will be put to
  the maintainer before the specification is written.
- **Later:** closure and finality of negotiations, leave and expiry,
  evidence privacy, and the legal interpretation of agreement types. Partial agreements and
  negotiation concurrency are decided for M3 by
  [ADR-0007](spec/adr/ADR-0007-negotiation-event-graph.md).

## Contributing and security

- Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
  Protocol changes start with the specification and its test vectors, then
  both implementations.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
  For the protocol, any input that makes a conforming verifier return `VALID`
  when it should not is a security issue.
