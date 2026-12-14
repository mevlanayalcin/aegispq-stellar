#!/usr/bin/env bash
# AegisPQ one-command demo.
#
# Everything in the default run is offline and reproducible: contract tests,
# TypeScript tests, an owner/worker keystore, a policy dry run against an
# offline state fixture, the two-worker vertical slice and the cost harness.
#
# It never submits a transaction and never spends Testnet XLM. The deploy stage
# is printed as SKIPPED unless STELLAR_CLI and a funded key are both available.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TMP="${TMPDIR:-/tmp}/aegispq-demo-$$"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT

CLI="node packages/cli/dist/index.js"
section() {
  printf '\n== %s ==\n' "$1"
}

section "AegisPQ demo — one invoice, two workers, one debit"
cat <<'TEXT'
Everything below runs locally. Amounts are Testnet XLM in stroops; Testnet XLM
has no market value. No wallet, API key or funded account is used.
TEXT

section "Build the SDK, CLI, MCP server and static app"
npm run build --silent

section "Contract tests (real Soroban host, no mocks)"
cargo test --workspace --offline

section "Threat-model and vertical-slice ID cross-check"
node tests/threat-matrix.mjs

section "Generate an owner keystore"
$CLI keygen --out "$TMP/keystore" --level Dsa65 --json

section "Dry run the settlement policy"
cp tests/fixtures/state.json "$TMP/state.json"
WORKER_A="GDWUSKGGFDI4FRXK5EBTRECZSVQSSWJHHJOGH6JWG3AUMFFMQ435DIAG"
WORKER_B="GDFJHLAXAUMHA4OWPOB4P7YO72AQR2HMIUYFOXLXE2DZGM633K7HZDQP"
MERCHANT="CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526"

set +e
$CLI dry-run --state "$TMP/state.json" --worker "$WORKER_B" \
  --merchant "$MERCHANT" --invoice 1 --amount 20000000 --json
DUP_EXIT=$?
$CLI dry-run --state "$TMP/state.json" --worker "$WORKER_B" \
  --merchant "$MERCHANT" --invoice 2 --amount 20000000 --json
FRESH_EXIT=$?
$CLI settle --vault CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM \
  --keystore "$TMP/keystore" --merchant "$MERCHANT" --invoice 2 \
  --amount 20000000 --dry-run-only --json
BUILD_EXIT=$?
set -e

if [ "$DUP_EXIT" -ne 1 ]; then
  echo "FAIL duplicate dry run exited $DUP_EXIT, expected 1" >&2
  exit 1
fi
if [ "$FRESH_EXIT" -ne 0 ]; then
  echo "FAIL fresh dry run exited $FRESH_EXIT, expected 0" >&2
  exit 1
fi
if [ "$BUILD_EXIT" -ne 0 ]; then
  echo "FAIL settlement construction exited $BUILD_EXIT, expected 0" >&2
  exit 1
fi
echo "PASS duplicate denied (exit 1), fresh invoice allowed (exit 0), call built"

section "Two-worker vertical slice in the TypeScript policy mirror"
node tests/vertical-slice.mjs

section "Protocol 30 cost harness"
node benches/protocol30-bench.mjs --json "$TMP/bench.json"

section "Testnet deployment"
if command -v stellar >/dev/null 2>&1; then
  echo "stellar CLI found: $(stellar --version | head -1)"
  echo "Building wasm for the vault, merchant and fleet contracts."
  stellar contract build --manifest-path contracts/aegis-vault/Cargo.toml
  stellar contract build --manifest-path contracts/aegis-merchant/Cargo.toml
  stellar contract build --manifest-path contracts/aegis-fleet/Cargo.toml
  echo "SKIPPED deploy/settle: this demo holds no funded Testnet account and"
  echo "does not submit transactions. Point AEGISPQ_BENCH_* at a deployed vault"
  echo "to record host costs with benches/protocol30-bench.mjs."
else
  echo "SKIPPED: stellar CLI not on PATH; wasm build and deploy were not run."
fi

section "Done"
echo "PASS offline demo complete. Evidence: tests/verify_judges.sh"
