# Verification

Every claim below comes from a command run in this worktree on 2026-12-14.
Commands are listed exactly; output is quoted from the run, trimmed where noted.

## Environment

```
rustc 1.100.1 (20ddd0171 2026-11-25)
cargo 1.100.1 (3acc79c0c 2026-11-05)
node v22.14.0
npm 10.9.2
stellar 30.0.1 (f2a7b74175c34585f3b30a1abf42a2d41cbcc390)
target wasm32v1-none installed
```

All contract WASM builds and tests ran with `stellar` installed on `PATH`. On a cold Cargo cache, run `cargo fetch --locked` once before running `cargo test --workspace --offline`. Verification artifacts (`evidence/local/verification.json` and `evidence/local/bench.json`) follow a deterministic two-commit pattern: `verification.json` records `commit` equal to the tested code commit immediately preceding the evidence commit whose diff modifies only `evidence/local/*` and `apps/web/public/data/local-benchmark.json`.

## Contract tests

```
cargo test --workspace --offline
```

Result: 44 tests passed, 0 failed.

| Crate | Tests |
|-------|-------|
| `aegis-vault` | 31 |
| `aegis-merchant` | 5 |
| `aegis-fleet` | 8 |

The vault suite covers 15 threat-model tests and `aegis-fleet` covers 6 (21
total), plus the vertical slice:
`one_invoice_two_workers_one_debit`,
`delegated_duplicate_rejected_across_two_independent_workers`,
`failed_transfer_leaves_budget_and_payable_state_unchanged`,
`reapproval_cannot_reset_paid_state`,
`revoke_before_settlement_blocks_the_signed_request` and the muxed
`None`/`Some(0)`/`u64::MAX` cases.

## Clippy

```
cargo clippy --workspace --all-targets --offline -- -D warnings
```

Result: PASS, 0 warnings.

## Threat matrix

```
node tests/threat-matrix.mjs
```

Result: 21 matrix IDs, 0 missing; 6 vertical-slice IDs, 0 missing. The script
parses `docs/THREAT_MODEL.md` and fails if a named Rust test function is absent.

## TypeScript tests

```
npm test -w @aegispq/sdk    # 6 files, 47 tests
npm test -w @aegispq/cli    # 1 file, 15 tests
npm test -w @aegispq/mcp    # 1 file, 14 tests
npm test -w @aegispq/web    # 1 file, 5 tests
```

All passed. The SDK suite covers:

- ML-DSA-44/65/87 keygen, sign and verify roundtrips.
- Pinned domain vector
  `2f5d757b65b995b754271c49488839780deff693d7d9b6ec155f383d42025159`.
- Pinned auth-message vector.
- Owner authorization entry: both factors present, no delegate smuggling.
- Muxed `None` vs `Some(0)` and `u64::MAX`.
- Duplicate receipt detection.
- Policy vertical slice (20 policy cases + unfunded-source RPC read test).

## Build

```
npm run typecheck --workspaces --if-present
npm run build
```

Both PASS. `npm run build` emits `packages/*/dist` and `apps/web/dist`
(683 modules, `dist/assets/index-*.js` 812.41 kB / 190.72 kB gzip).

## wasm

```
stellar contract build --manifest-path contracts/aegis-vault/Cargo.toml
stellar contract build --manifest-path contracts/aegis-merchant/Cargo.toml
stellar contract build --manifest-path contracts/aegis-fleet/Cargo.toml
```

All PASS. Vault output:

```
Wasm File: target/wasm32v1-none/release/aegis_vault.wasm
Wasm Hash: 1fc2e99b353f619d1b4da92025fafdf71f2edaacd78af853c04224c2ce7a2c6a
Wasm Size: 38871 bytes optimized (original size was 43778 bytes)
Exported Functions: 23 found
```

This hash matches the WASM binary uploaded and instantiated on Stellar Testnet in `evidence/testnet/proof.json`.

## Benchmark

Two measurements are provided:

1. **Local cryptographic & XDR sizing** (`node benches/protocol30-bench.mjs --json evidence/local/bench.json`, `iterations: 30` deterministic byte sizes; machine-dependent wall-clock ms medians live in `evidence/local/bench.json`):

| Variant | pk | sig | auth entry |
|---------|----|-----|------------|
| Ed25519 (account auth) | 32 B | 64 B | 480 B |
| ML-DSA-44 + Ed25519 | 1312 B | 2420 B | 2908 B |
| ML-DSA-65 + Ed25519 | 1952 B | 3309 B | 3800 B |
| ML-DSA-87 + Ed25519 | 2592 B | 4627 B | 5116 B |

2. **Live Stellar Testnet Protocol 30 host RPC simulation** (`node scripts/testnet_prove.mjs` -> `evidence/testnet/benchmark.json`):

| Scheme / Operation | pk (B) | sig (B) | Host CPU insns | Read (B) | Write (B) | `minResourceFee` (stroops) |
|--------------------|--------|---------|----------------|----------|-----------|----------------------------|
| `Ed25519` (worker `settle_invoice`) | 32 | 64 | 3,245,409 | 144 | 4,500 | 138,486 |
| `Ed25519` (source `deposit_muxed`) | 32 | 64 | 1,262,196 | 144 | 524 | 72,244 |
| `ML-DSA-44 + Ed25519` (root `set_budget`) | 1,312 | 2,420 | 4,375,578 | 0 | 2,032 | 18,714 |
| `ML-DSA-65 + Ed25519` (root `set_budget`) | 1,952 | 3,309 | 5,435,225 | 0 | 2,672 | 21,430 |
| `ML-DSA-87 + Ed25519` (root `set_budget`) | 2,592 | 4,627 | 7,162,912 | 0 | 3,312 | 25,375 |

No host number is estimated; every host row comes directly from live `simulateTransaction` on `https://soroban-testnet.stellar.org`.

## Testnet status (Live Verified — Protocol 30)

Executed via `node scripts/testnet_prove.mjs` against `https://soroban-testnet.stellar.org` (`protocolVersion: 30`, ledgers `6251889–6251914`, `24` transactions). Committed `evidence/testnet/proof.json` and `evidence/testnet/benchmark.json` are unmodified byte-for-byte generator output; `simulation.error` strings are stored verbatim (Protocol 30 returns single-line `"HostError: Error(Contract, #22)"` / `"HostError: Error(Contract, #15)"` / `"HostError: Error(Contract, #6)"` without diagnostic event trailers, while `--self-check` also validates multi-line parsing).

- `aegis-fleet`: `CDMSA3WFCFT6RASDT4AIOR3VXZWYBDEEEZFL7SGZ5U2TEDG64K6HPT73`
- `aegis-merchant`: `CA3NIE4QINEHUC7GKBIQTBJK5SCCYAMGZNLKTMXY5Q3BYGUUHQJOPBHS`
- `aegis-vault-v1` (CAP-85 `ExternalRef`): `CCOP2NJKCCWOI737QR4JZIQJMELPZVSKF2CJMXVLYNFTDCUBERG6X55A`
- `aegis-vault-v2` (CAP-85 `Pinned` opt-out): `CAIZSX5P3PLGC4URWN63FHF7EDAFESIGOLW5DOMTWO42TIVI46XLDLIS`
- Worker A `settle_invoice #1`: `37e3a94d10ed291a95f1c505d8d2a8ab680e76580bbadbc54ab5a6420e64658a` (`SUCCESS`, ledger `6251901`, `feeCharged` `417,302` stroops vs simulated `minResourceFee` `482,041` stroops; under Soroban Protocol 20+ fee refund rules, unused simulated write/rent budget is refunded at ledger close so final `feeCharged` is lower than `minResourceFee`)
- Worker B duplicate `settle_invoice #1` (pre-freeze): `HostError: Error(Contract, #22)` (`AlreadyPaid`), `vault.spent` unchanged at `10000000`
- CAP-84 `deposit_muxed` `W...(id=42)`: `ebd27e86183e0516c4a62960379734fbe946da2fba9c1246fbdfad87789c0dd9` (ledger `6251902`)
- Root `approve_invoice #3` (unpaid target): `e072044f713aa1db4a0285f0430f4306835f302e255bf3efc8ec8e4284e66974` (ledger `6251903`)
- Emergency `freeze_session`: `cfc384674b4679f4337c00afa9f2db0d2e7a4dd5cb205b61ce5f7316a78ae510` (`lastModifiedLedgerSeq == 6251904`), followed by post-freeze Worker B rejection on unpaid invoice #3: `HostError: Error(Contract, #15)` (`SessionFrozen`)
- CAP-85 `extend_executable_ref_ttl`: `a312f1d2331ee7f7989e396124239445310e638f06acb0f1e22fbe29a07b955c` (`liveUntilLedgerSeq` `6372853` -> `6382854`, ledger `6251905`)
- CAP-85 `detach_to_pinned_wasm`: `91ad325eea3ac744a4888ce86fbee13ec13c95b51431a55f644bf5692b557570` (`Attached` -> `Pinned`, ledger `6251906`)
- CAP-85 `propose_upgrade` (`aegis-vault-v1` -> `c9681981...bff904`): `78e7c42613f63d04d48ec1fcc2d85d0e4bd3970537a38f95275c0ffce1868da9` (ledger `6251911`, early `execute_upgrade` rejected `HostError: Error(Contract, #6)` `TimelockNotElapsed`)
- CAP-85 `execute_upgrade` (after 5s timelock): `c7b4ee3bd9b9ce35ac81c07a3ae387688b6614932ec443dbcccc311d7c07c745` (ledger `6251914`; `vault1` updated to `c9681981...`, `vault2` stayed `Pinned`)

Operators can re-run or extend with their own funded key via `scripts/testnet_prove.mjs` or the CLI:

```
aegispq keygen --out ./keystore
aegispq approve --vault C... --keystore ./keystore --merchant C... \
  --invoice 1 --token C... --amount 20000000 --deadline 1700086400 --agents G...
aegispq session register --vault C... --keystore ./keystore --delegate G... \
  --per-tx-cap 20000000 --epoch-limit 100000000 \
  --tokens C... --destinations C... --expiry-ledger 100000
aegispq settle --vault C... --keystore ./keystore --merchant W... \
  --invoice 1 --amount 20000000
aegispq receipt --merchant C... --vault C... --invoice 1 --state state.json
```

## Edge cases and risks

- **Live Testnet contracts & RPC retention.** Deployed contracts run on Stellar Testnet with zero-value Testnet XLM. Soroban Testnet RPC retains recent ledgers (~24h–7d depending on node pruning) and Testnet resets periodically; `./tests/verify_judges.sh` and `scripts/collect-evidence.mjs` verify `evidence/testnet/proof.json` locally first (including `fn === "settle_invoice"` and `contract === vault` on `workerATxHash`), then dynamically look up all 24 committed transactions on Soroban Testnet RPC (plus a fail-closed deep envelope and fee verification on `workerATxHash`) with automatic Horizon Testnet archival fallback (`https://horizon-testnet.stellar.org`), reporting `SKIPPED` (never `PASS` or false `FAIL`) if both endpoints report `NOT_FOUND`/404, are unreachable, or `AEGISPQ_OFFLINE=1` is set.
- **Upgrade WASM provenance.** In `scripts/testnet_prove.mjs` (`aegis_vault_v2_upgrade.wasm`, SHA-256 `c9681981...bff904`), the v2 upgrade artifact is deterministically derived in-script by appending custom section `aegispq-v2` to the compiled release `aegis_vault.wasm` (`1fc2e99b...7a2c6a`), proving CAP-85 upgrade execution end-to-end without maintaining a duplicate contract crate.
- **Self-check & host clock offset.** `node scripts/testnet_prove.mjs --self-check` validates `SimulationResult` error-code parsing across both single-line and multi-line formats. Committed `evidence/testnet/proof.json` `generatedAt` (`2026-12-14T21:20:07.808Z`) is host-local from an unsynchronized runner clock and is non-authoritative: comparing against Horizon ledger `6251914` (`execute_upgrade`, `closed_at: 2026-12-14T21:20:23Z`, after `propose_upgrade` ledger `6251911` `closed_at: 2026-12-14T21:20:08Z`) implies at least `15.2 s` of lag at generation time (a later sample on that host showed `13.76 s`, attributable to unverified clock drift). The on-chain Horizon `closed_at` ledger timestamps are authoritative.
- **Offline fixture.** `tests/fixtures/state.json` is Testnet-shaped and marked as a fixture for deterministic CI dry-runs.
- **Browser mirror.** `apps/web` runs the same `@aegispq/sdk` policy evaluator locally, while the Soroban contract re-checks every condition on-chain.
- **Protocol 30 dependency.** Contracts pin `soroban-sdk = "=30.0.0"`; the wasm build requires `stellar-cli >= 30.0.0`.
- **Receipts belong to `settle_invoice`.** A malicious merchant could refuse to record a receipt, and direct SAC `transfer` invocations via root or CAP-71 `__check_auth` mark the invoice `Paid` inside `aegis-vault` without invoking `aegis-merchant::record_receipt` or emitting `InvoiceSettled` / `ReceiptRecorded`. Recovery assumes settlement went through `settle_invoice`.
- **Dependency security triage (`npm audit`).** `npm audit --omit=dev` reports **0** production vulnerabilities. The 7 advisories reported during `npm install` (`vitest`, `@vitest/mocker`, `tinypool`, `vite`, `vite-node`, `esbuild`, `tsx`) belong exclusively to dev/test tooling and are never shipped in built contract/SDK runtime bundles.
