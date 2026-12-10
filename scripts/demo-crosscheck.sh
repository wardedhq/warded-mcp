#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# demo-crosscheck.sh checks the offline demo with the reference verifiers
# of the Warded protocol.
#
#   scripts/demo-crosscheck.sh
#   WARDED_REPO=/path/to/wardedhq/warded scripts/demo-crosscheck.sh
#
# It builds warded-demo, checks its transcript (--check) and keeps its
# files (--out). checks.tsv lists every agreement file and request bundle
# the demo wrote, with the verdict and error code that the protocol
# module's verifier gave inside the demo. The tests of did:warded owners
# (TestWardedCrosscheckFiles, run with WARDED_CROSSCHECK_OUT) write a
# second checks.tsv: the key event logs (owner-kel.json) of owners that
# the gateway created, rotated and migrated to, with request bundles signed
# under them. Each of these files is then verified again with:
#   - warded-verify, the Go reference verifier, built from the protocol
#     module that go.mod pins (no other module);
#   - the TypeScript reference verifier, when WARDED_REPO names a checkout
#     of wardedhq/warded (at the commit go.mod pins) and node 24 or later
#     is installed: node "$WARDED_REPO/interop/ts-verifier/src/cli.ts".
# Every verifier must give the same verdict, error code and exit status.
# The exit status is 0 when they all agree, 1 otherwise.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

cd "$root"
go build -trimpath -o "$tmp/warded-demo" ./cmd/warded-demo
go build -trimpath -o "$tmp/warded-verify" github.com/wardedhq/warded/protocol/cmd/warded-verify
"$tmp/warded-demo" --check --out "$tmp/files"
WARDED_CROSSCHECK_OUT="$tmp/owner" go test -count=1 -run '^TestWardedCrosscheckFiles$' ./cmd/warded >/dev/null

ts=
if [ -n "${WARDED_REPO:-}" ]; then
	ts="$WARDED_REPO/interop/ts-verifier/src/cli.ts"
	if [ ! -f "$ts" ]; then
		echo "demo-crosscheck: $ts does not exist (WARDED_REPO)" >&2
		exit 1
	fi
	if ! command -v node >/dev/null 2>&1; then
		echo "demo-crosscheck: WARDED_REPO is set but node is not installed" >&2
		exit 1
	fi
else
	echo "demo-crosscheck: WARDED_REPO is not set: the TypeScript verifier is skipped" >&2
fi

# answer runs a verifier and prints "VERDICT CODE STATUS", with "-" for no
# code. Both verifiers print their result as one line of JSON that starts
# with the verdict and the error.
answer() {
	set +e
	out=$("$@" 2>/dev/null)
	status=$?
	set -e
	printf '%s\n' "$out" | sed -nE 's/^\{"verdict":"([A-Z]+)","error":(null|"([A-Z_]+)").*/\1 \3/p' | {
		read -r verdict code || true
		printf '%s %s %s\n' "${verdict:-?}" "${code:--}" "$status"
	}
}

tab=$(printf '\t')
n=0
failed=0
# check verifies every file that "$1/checks.tsv" lists.
check() {
cd "$1"
while IFS=$tab read -r kind at owner server file verdict code || [ -n "${kind:-}" ]; do
	case $kind in '' | '#'*) continue ;; esac
	case $verdict in
	VALID) status=0 ;;
	INVALID) status=1 ;;
	*) status=2 ;;
	esac
	want="$verdict $code $status"
	case $kind in
	verify | verify-request) set -- "$kind" --at "$at" ;;
	keys) set -- keys ;;
	*)
		echo "demo-crosscheck: unknown check $kind in checks.tsv" >&2
		exit 1
		;;
	esac
	[ "$owner" = - ] || set -- "$@" --owner "$owner"
	[ "$server" = - ] || set -- "$@" --server "$server"
	set -- "$@" "$file"
	for v in go ts; do
		case $v in
		go) got=$(answer "$tmp/warded-verify" "$@") ;;
		ts)
			[ -n "$ts" ] || continue
			got=$(answer node "$ts" "$@")
			;;
		esac
		if [ "$got" = "$want" ]; then
			echo "ok        $v  $kind --at $at $file: $want"
		else
			echo "MISMATCH  $v  $kind --at $at $file: got $got, want $want"
			failed=1
		fi
	done
	n=$((n + 1))
done <checks.tsv
}
check "$tmp/files"
check "$tmp/owner"

if [ "$n" -eq 0 ]; then
	echo "demo-crosscheck: checks.tsv lists nothing" >&2
	exit 1
fi
if [ "$failed" -ne 0 ]; then
	echo "demo-crosscheck: a verifier disagrees with the demo or the tests (see above)" >&2
	exit 1
fi
if [ -n "$ts" ]; then
	echo "demo-crosscheck: $n files; the Go and TypeScript reference verifiers agree with the demo and the tests."
else
	echo "demo-crosscheck: $n files; the Go reference verifier agrees with the demo and the tests (TypeScript skipped)."
fi
