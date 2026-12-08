# Contributing to warded gateway

Thanks for helping. warded gateway is a security tool: every change is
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
git clone https://github.com/wardedhq/gateway
cd gateway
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
go test -race ./...
go vet ./...
gofmt -l .            # must print nothing
govulncheck ./...     # go install golang.org/x/vuln/cmd/govulncheck@latest
golangci-lint run     # optional locally, enforced in CI
```

Tests must be table-driven where it makes sense, must pass with `-race`, and
must never contain real phone numbers, names, message content or keys. Use
obviously fake values such as `15550000001@s.whatsapp.net`.

Do not run `go get` or change `go.mod`/`go.sum` in a feature pull request;
dependency updates go through Dependabot or a dedicated pull request with a
justification.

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
