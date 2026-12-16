# AegisPQ — Agent & Judge Runbook

Machine-readable entrypoint for autonomous verification and local execution. Zero secrets or funded keys are required to build, test, or verify committed Testnet evidence.

## Quick Commands

```bash
npm install
./scripts/demo.sh          # One-command build + unit tests + offline vertical slice + cost table
./tests/verify_judges.sh   # 16-check verification matrix (Rust + TS + WASM + Testnet proof/RPC)
```

For offline environments (air-gapped or after Soroban Testnet retention pruning):

```bash
cargo fetch --locked       # Once when Cargo cache is cold
AEGISPQ_OFFLINE=1 ./tests/verify_judges.sh
```

## Components & Entrypoints

| Target | Command | Notes |
|--------|---------|-------|
| Rust workspace | `cargo test --workspace --offline --locked` | `44` tests (`aegis-vault` 31, `aegis-merchant` 5, `aegis-fleet` 8) |
| Threat matrix | `node tests/threat-matrix.mjs` | Verifies all `21` threats + `6` vertical-slice IDs in `docs/THREAT_MODEL.md` |
| TypeScript suite | `npm test` | `81` tests (`@aegispq/sdk` 47, `@aegispq/cli` 15, `@aegispq/mcp` 14, `@aegispq/web` 5) |
| Web dashboard | `npm run dev -w @aegispq/web` | Local Vite server; live copy at GitHub Pages |
| MCP stdio server | `AEGISPQ_STATE=tests/fixtures/state.json node packages/mcp/dist/index.js` | Exposes `get_budget`, `dry_run_policy`, `submit_payment`, `get_receipt` |
| CLI binary | `node packages/cli/dist/index.js --help` | `dry-run` (supports `W...`), `inspect`, `receipt`, `keygen`, `settle` |
| Testnet proof | `node scripts/check-testnet-proof.mjs --live` | Verifies all 24 TXs + fail-closed `workerATxHash` XDR & fee parity |

## Key Evidence Files

- `evidence/testnet/proof.json` — Live Stellar Testnet (Protocol 30) contract IDs (`aegis-fleet`, `aegis-merchant`, `aegis-vault` v1 & `Pinned` v2) and `24` transaction hashes (`ledgers 6251889–6251914`).
- `evidence/testnet/benchmark.json` — Live Soroban `simulateTransaction` host CPU/write/fee measurements for Ed25519 and ML-DSA-44/65/87.
- `evidence/local/verification.json` — Deterministic verification log tied to the immediately preceding code commit.
