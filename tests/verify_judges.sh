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

run_cargo_tests() {
  cargo test --workspace --offline
}
if run_cargo_tests >"$LOG_DIR/cargo-test" 2>&1; then
  rust_total=$(node -e 'const fs=require("fs");const s=fs.readFileSync(process.argv[1],"utf8");let sum=0;for(const m of s.matchAll(/test result: ok\. (\d+) passed; 0 failed;/g))sum+=Number(m[1]);if(sum<41||/test result: FAILED/.test(s))process.exit(1);console.log(sum);' "$LOG_DIR/cargo-test" 2>/dev/null)
  if [ -n "${rust_total:-}" ]; then
    record "contract tests ($rust_total passed)" "PASS" "cargo test --workspace --offline"
  else
    record "contract tests (expected >=41 passed)" "FAIL" "count mismatch"
    tail -30 "$LOG_DIR/cargo-test" >&2
  fi
else
  record "contract tests" "FAIL" "cargo test failed"
  tail -30 "$LOG_DIR/cargo-test" >&2
fi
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

if [ -f "evidence/testnet/proof.json" ] && [ -f "evidence/testnet/benchmark.json" ]; then
  run "Testnet proof & benchmark integrity" testnet-integrity node scripts/check-testnet-proof.mjs --offline
  if [ -s "$LOG_DIR/testnet-integrity" ]; then
    sed 's/^/  /' "$LOG_DIR/testnet-integrity"
  fi
  if [ "${AEGISPQ_OFFLINE:-0}" = "1" ]; then
    skip "Live Testnet RPC / archival Horizon check" "AEGISPQ_OFFLINE=1"
  else
    start=$(date +%s)
    node scripts/check-testnet-proof.mjs --live >"$LOG_DIR/testnet-live" 2>&1
    live_rc=$?
    end=$(date +%s)
    if [ "$live_rc" -eq 0 ]; then
      record "Live Testnet RPC / archival Horizon check" "PASS" "$((end - start))s"
      sed 's/^/  /' "$LOG_DIR/testnet-live"
    elif [ "$live_rc" -eq 3 ]; then
      reason=$(cat "$LOG_DIR/testnet-live")
      skip "Live Testnet RPC / archival Horizon check" "${reason#SKIPPED: }"
    else
      record "Live Testnet RPC / archival Horizon check" "FAIL" "$((end - start))s"
      echo "--- Live Testnet RPC / archival Horizon check failed ---" >&2
      tail -30 "$LOG_DIR/testnet-live" >&2
    fi
  fi
else
  skip "Testnet proof & benchmark integrity" "evidence/testnet/proof.json absent"
  skip "Live Testnet RPC / archival Horizon check" "evidence/testnet/proof.json absent"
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
