# Contributing to warded

Thanks for helping. warded is a security tool: every change is
reviewed against the [security invariants](#security-invariants) below
before anything else.

Changes to the Warded protocol itself (specification, verifiers, test
vectors) belong in [wardedhq/warded](https://github.com/wardedhq/warded).

## Development setup

- Go: the version in `go.mod` (the `toolchain` line is honoured automatically).
- macOS: Xcode Command Line Tools (the Keychain integration uses cgo).
- Linux: a Secret Service provider (GNOME Keyring or KWallet) to run warded
  end to end. Unit tests do not need one.
- Windows: nothing extra.

```sh
git clone https://github.com/wardedhq/warded-mcp
cd warded-mcp
go build ./cmd/warded
```

To try it without touching your real data, point `WARDED_HOME` at a scratch
directory:

```sh
WARDED_HOME="$(mktemp -d)" ./warded setup
```

Use a test WhatsApp account, not your personal one.

## Checks

There is no Makefile; CI runs these commands, and so should you before
opening a pull request:

```sh
go test -race -timeout 30m ./...
go vet ./...
gofmt -l .            # must print nothing
govulncheck ./...     # go install golang.org/x/vuln/cmd/govulncheck@latest
golangci-lint run     # optional locally, enforced in CI
go run ./cmd/warded-demo --check      # the offline demo still tells the same story
scripts/demo-crosscheck.sh            # its files, re-checked with the reference verifiers
```

`scripts/demo-crosscheck.sh` uses the Go reference verifier of the pinned
protocol module; with `WARDED_REPO` pointing to a checkout of
wardedhq/warded and Node 24 or later, it also runs the TypeScript one.

Tests must be table-driven where it makes sense, must pass with `-race`, and
must never contain real phone numbers, names, message content or keys. Use
obviously fake values such as `15550000001@s.whatsapp.net`.

Do not run `go get` or change `go.mod`/`go.sum` in a feature pull request;
dependency updates go through Dependabot or a dedicated pull request with a
justification.

### Golden files

Some tests compare output with files under `testdata/`:

- **Off-mode goldens** (`testdata/offmode/` in `cmd/warded`,
  `internal/confirm`, `internal/mcpserver` and `internal/policy`) pin that
  an install which never turns per-agent permissions on behaves and stores
  its data exactly as before. They are never regenerated to
  make a test pass: a difference is a regression until a reviewer agrees
  otherwise, in the pull request that changes them.
- **The demo transcript** (`internal/demo/testdata/transcript.golden`) is
  what `warded-demo --check` compares with.

Tests that can rewrite a golden take an explicit flag (`-update` for the
demo, `WARDED_UPDATE_OFFMODE=1` for the off-mode goldens). Review every
rewritten golden line by line before committing it.

## Security invariants

Every change must keep these true. A pull request that weakens one will not
be merged, however useful the feature.

1. **Nothing but MCP JSON-RPC on stdout.** Never `fmt.Print*`, `os.Stdout`
   or a logger writing to stdout in code reachable from `warded serve`. Logs
   go to stderr.
2. **No message bodies, keys or raw JIDs/phone numbers in logs.** Use
   `logx.Redact` for identifiers. Audit entries store a hash of the text, not
   the text.
3. **Sends only via `confirm.ConfirmedDraft`.** The WhatsApp client's `Send`
   takes nothing else, and a `ConfirmedDraft` is only produced by
   `(*confirm.Confirmer).Confirm` after explicit human approval. Do not add
   another send path, a "skip confirmation" flag, or a way to construct a
   `ConfirmedDraft` outside the `confirm` package.
4. **Fail closed.** Any error, timeout, cancel or missing confirmation
   channel means no send. A refusal is never retried on another channel.
5. **The policy is never changeable (or readable) from MCP.** Only the
   `warded policy` CLI changes it. Do not add MCP tools, resources or prompts
   that touch the policy, pair devices or export data.
6. **Read-only and nothing exposed by default.** New settings must default
   to the safer option.
7. **Third-party text is wrapped as untrusted** (`internal/untrusted`) before
   it reaches the model.
8. **No network listeners, webhooks or telemetry.** No presence, read
   receipts or link previews.
9. **No plaintext at rest.** Data goes in the encrypted store; the key stays
   in the OS credential store with no plaintext fallback.

Note on invariant 6: per-agent permissions are opt-in by decision of
ADR-0010 (wardedhq/warded). Turning them on narrows what AI apps can do,
so it needs only a terminal code; turning them off widens it, so it needs
a system dialog. With no configuration, warded behaves exactly as before,
which the off-mode goldens pin.

Per-agent permissions (Warded) add these invariants:

10. **VALID only.** A checked call proceeds only when the protocol
    verifier returns VALID on a bundle the gateway built from its own data,
    with the pinned owner and this gateway as server. Any error is a
    refusal, never VALID.
11. **The owner key is CLI-only.** Only terminal commands load it
    (`internal/ownerkey`). No server-side package (the MCP server, the
    gate, the relay, the authority store, the agent key, the record codec,
    the profile) reaches `internal/ownerkey` or `internal/authcli`, and the
    files of `warded serve` and `warded agent run` do not import them; an
    import-graph test enforces both. Those two commands share the `warded`
    binary with the terminal commands, so runtime tests check that they
    never open the owner key.
12. **Authority enters through the CLI only.** No MCP tool, resource or
    prompt can obtain, change, enroll or revoke a permission, a status, an
    agreement or a key event. The gate never takes delegations, statuses
    or agreements from a tool call.
13. **Refusals name no command.** The text a model receives on a refusal
    explains it for the user and never names a `warded` command (a test
    scans every reason). Fix commands appear only where the user reads
    them: the CLI's standard error and `warded status`.

The words matter too. The docs, the CLI strings and the demo transcript
never use the word `isolation` (except inside the same-user sentence) or
the phrase `proof that the gateway enforced`; `cmd/warded/copyrule_test.go`
scans them. The same-user sentence (`profile.SameUserSentence`) is quoted
verbatim wherever per-agent permissions are documented.

### Packages and import rules

| Package | Role | May import (besides the standard library and the protocol module) |
| ------- | ---- | ----------------------------------------------------------------- |
| `internal/profile` | warded-mcp profile 1: actions, resources, arguments objects, codes, refusal texts, caps | `chatid` |
| `internal/chatid` | chat identifier normalization | nothing |
| `internal/gate` | the per-agent check of each tool call | `authstore`, `audit`, `profile`, `chatid`, `evidence` |
| `internal/authstore` | the permission data, its MACs, the single-use table, decision records | `audit`, `keystore`, `store` |
| `internal/evidence` | the decision record format and evidence packs | `authstore` |
| `internal/agentkey` | an agent's key and its permission file | `keystore`, `profile` |
| `internal/relay` | `warded agent run`: the stdio relay | `agentkey`, `profile`, `chatid` |
| `internal/ownerkey` | the owner key and its signing log (CLI only) | `keystore`, `authstore` |
| `internal/authcli` | the per-agent commands | anything except `demo` |
| `internal/demo`, `cmd/warded-demo` | the offline demo | anything; `cmd/warded` never imports `demo` |

`cmd/warded/importgraph_test.go` enforces these rules and that no new
module is required except `github.com/wardedhq/warded/protocol`.

If a change touches any of these areas, say so in the pull request
description and explain why the invariant still holds.

## Pull requests

- Keep pull requests focused; open an issue first for larger changes.
- Update README.md or THREAT_MODEL.md when behaviour or guarantees
  change.
- Security vulnerabilities: do **not** open a pull request; follow
  [SECURITY.md](SECURITY.md).

### Developer Certificate of Origin

All commits must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/):

```sh
git commit -s -m "confirm: explain why the dialog code is six characters"
```

This adds a `Signed-off-by: Your Name <you@example.com>` line certifying that
you wrote the change or have the right to submit it under the project's
license (GPL-3.0-or-later).

## Releases

Releases are built with GoReleaser (`.goreleaser.yaml`). The darwin builds use
cgo, so the release must run on macOS.

TODO:

- Add a release workflow (macOS runner, `id-token: write` for keyless cosign
  signing, syft for SBOMs), pinned to commit SHAs like `ci.yml`.
- Add Developer ID signing and notarization for macOS binaries.
- Publish the Homebrew tap `wardedhq/tap`.

## License

By contributing you agree that your contributions are licensed under
GPL-3.0-or-later.
