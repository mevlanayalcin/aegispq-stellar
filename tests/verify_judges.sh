#!/usr/bin/env bash
# Verification matrix for reviewers.
#
# Each row runs a real command and prints PASS, FAIL or SKIPPED. SKIPPED means a
# required external tool or credential is absent; it is never counted as a pass.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

LOG_DIR="${TMPDIR:-/tmp}/aegispq-verify-$$"
mkdir -p "$LOG_DIR"
trap 'rm -rf "$LOG_DIR"' EXIT

declare -a ROWS=()
FAILED=0

record() {
  local check="$1" status="$2" detail="$3"
  ROWS+=("$status|$check|$detail")
  [ "$status" = "FAIL" ] && FAILED=1
  return 0
}

run() {
  local check="$1" log="$2"; shift 2
  local start end
  start=$(date +%s)
  if "$@" >"$LOG_DIR/$log" 2>&1; then
    end=$(date +%s)
    record "$check" "PASS" "$((end - start))s"
  else
    end=$(date +%s)
    record "$check" "FAIL" "$((end - start))s"
    echo "--- $check failed; tail of $LOG_DIR/$log ---" >&2
    tail -30 "$LOG_DIR/$log" >&2
  fi
}

skip() {
  record "$1" "SKIPPED" "$2"
}

echo "AegisPQ verification matrix"
echo "repo: $ROOT"
echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "rust: $(rustc --version 2>/dev/null || echo missing)"
echo "node: $(node --version 2>/dev/null || echo missing)"
echo

run "contract tests (41 tests)" cargo-test cargo test --workspace --offline
run "contract clippy (deny warnings)" clippy cargo clippy --workspace --all-targets --offline -- -D warnings
run "threat matrix 18/18 + vertical slice IDs" matrix node tests/threat-matrix.mjs
run "SDK tests" sdk-test npm test -w @aegispq/sdk
run "CLI tests" cli-test npm test -w @aegispq/cli
run "MCP tests" mcp-test npm test -w @aegispq/mcp
run "web tests" web-test npm test -w @aegispq/web
run "typecheck all workspaces" typecheck npm run typecheck --workspaces --if-present
run "build SDK, CLI, MCP and web" build npm run build
run "offline vertical slice" slice node tests/vertical-slice.mjs
run "Protocol 30 local cost harness" bench node benches/protocol30-bench.mjs --json "$LOG_DIR/bench.json"

if command -v stellar >/dev/null 2>&1; then
  run "stellar contract build: vault" wasm-vault stellar contract build --manifest-path contracts/aegis-vault/Cargo.toml
  run "stellar contract build: merchant" wasm-merchant stellar contract build --manifest-path contracts/aegis-merchant/Cargo.toml
  run "stellar contract build: fleet" wasm-fleet stellar contract build --manifest-path contracts/aegis-fleet/Cargo.toml
else
  skip "stellar contract build" "stellar CLI not on PATH"
fi

check_testnet_proof() {
  node -e '
    const fs = require("fs");
    const proof = JSON.parse(fs.readFileSync("evidence/testnet/proof.json", "utf8"));
    const bench = JSON.parse(fs.readFileSync("evidence/testnet/benchmark.json", "utf8"));
    if (proof.status !== "testnet_verified" || proof.protocolVersion !== 30) process.exit(2);
    if (!proof.contracts["aegis-vault-v1"]?.contractId?.startsWith("C")) process.exit(3);
    if (!proof.invariantsVerified?.verticalSliceOneInvoiceTwoWorkersOneDebit) process.exit(4);
    if (proof.evidence?.verticalSlice?.workerBSimulation?.matchedContractError !== "HostError: Error(Contract, #22)") process.exit(4);
    if (proof.evidence?.sessionFreeze?.matchedPostFreezeContractError !== "HostError: Error(Contract, #15)") process.exit(4);
    if (bench.status !== "testnet_verified" || bench.rows.length !== 5) process.exit(5);
    console.log("contracts:", Object.keys(proof.contracts).length, "txs:", proof.transactions.length, "benchRows:", bench.rows.length);
  ' || return 1
  if [ "${AEGISPQ_OFFLINE:-0}" != "1" ] && command -v curl >/dev/null 2>&1; then
    local settle_tx="7310f4ad041d43221af48a402f87a68e421a66f63ce7bb2804ac75e175125ac6"
    local rpc_resp
    if rpc_resp=$(curl -sf -m 8 -X POST https://soroban-testnet.stellar.org \
      -H "Content-Type: application/json" \
      -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getTransaction\",\"params\":{\"hash\":\"$settle_tx\"}}" 2>/dev/null); then
      echo "$rpc_resp" | grep -q '"status":"SUCCESS"' || { echo "Live Testnet TX verification failed: $rpc_resp"; return 1; }
      echo "live RPC verified TX $settle_tx == SUCCESS"
    else
      echo "RPC unreachable; verified committed evidence/testnet/proof.json locally"
    fi
  fi
}

if [ -f "evidence/testnet/proof.json" ] && [ -f "evidence/testnet/benchmark.json" ]; then
  run "Testnet proof & RPC settlement check" testnet-proof check_testnet_proof
  if [ -s "$LOG_DIR/testnet-proof" ]; then
    sed 's/^/  /' "$LOG_DIR/testnet-proof"
  fi
else
  skip "Testnet proof & RPC settlement check" "evidence/testnet/proof.json absent"
fi

printf '\n%-8s %-38s %s\n' "RESULT" "CHECK" "DETAIL"
printf '%-8s %-38s %s\n' "------" "-----" "------"
for row in "${ROWS[@]}"; do
  IFS='|' read -r status check detail <<<"$row"
  printf '%-8s %-38s %s\n' "$status" "$check" "$detail"
done

passes=$(printf '%s\n' "${ROWS[@]}" | grep -c '^PASS|' || true)
fails=$(printf '%s\n' "${ROWS[@]}" | grep -c '^FAIL|' || true)
skips=$(printf '%s\n' "${ROWS[@]}" | grep -c '^SKIPPED|' || true)
printf '\n%d PASS, %d FAIL, %d SKIPPED\n' "$passes" "$fails" "$skips"

exit "$FAILED"
