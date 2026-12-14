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

All contract WASM builds and tests ran with `stellar` installed on `PATH`.

## Contract tests

```
cargo test --workspace --offline
```

Result: 41 tests passed, 0 failed.

| Crate | Tests |
|-------|-------|
| `aegis-vault` | 31 |
| `aegis-merchant` | 5 |
| `aegis-fleet` | 5 |

The vault suite includes all 18 threat-model tests and the vertical slice:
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

Result: 18 matrix IDs, 0 missing; 6 vertical-slice IDs, 0 missing. The script
parses `docs/THREAT_MODEL.md` and fails if a named Rust test function is absent.

## TypeScript tests

```
npm test -w @aegispq/sdk    # 5 files, 44 tests
npm test -w @aegispq/cli    # 1 file, 10 tests
npm test -w @aegispq/mcp    # 1 file, 11 tests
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
- Policy vertical slice (18 policy cases).

## Build

```
npm run typecheck --workspaces --if-present
npm run build
```

Both PASS. `npm run build` emits `packages/*/dist` and `apps/web/dist`
(683 modules, `dist/assets/index-*.js` 812.34 kB / 190.70 kB gzip).

## wasm

```
stellar contract build --manifest-path contracts/aegis-vault/Cargo.toml
stellar contract build --manifest-path contracts/aegis-merchant/Cargo.toml
stellar contract build --manifest-path contracts/aegis-fleet/Cargo.toml
```

All PASS. Vault output:

```
Wasm File: target/wasm32v1-none/release/aegis_vault.wasm
Wasm Hash: 368b4aa6db7234fe7c9f4c7481ed8ea46b984d89ff97993f1b12f559092c9b1d
Wasm Size: 38683 bytes optimized (original size was 43581 bytes)
Exported Functions: 23 found
```

This hash matches the WASM binary uploaded and instantiated on Stellar Testnet in `evidence/testnet/proof.json`.

## Benchmark

Two measurements are provided:

1. **Local cryptographic & XDR sizing** (`node benches/protocol30-bench.mjs --json evidence/local/bench.json`, `iterations: 30` wall-clock medians; exact latest sub-ms medians live in `evidence/local/bench.json`):

| Variant | pk | sig | auth entry | keygen | sign | verify |
|---------|----|-----|------------|--------|------|--------|
| Ed25519 (account auth) | 32 B | 64 B | 480 B | 0.000 ms | 0.397 ms | 1.079 ms |
| ML-DSA-44 + Ed25519 | 1312 B | 2420 B | 2908 B | 0.320 ms | 1.614 ms | 0.271 ms |
| ML-DSA-65 + Ed25519 | 1952 B | 3309 B | 3800 B | 0.284 ms | 1.600 ms | 0.428 ms |
| ML-DSA-87 + Ed25519 | 2592 B | 4627 B | 5116 B | 0.385 ms | 1.199 ms | 0.387 ms |

2. **Live Stellar Testnet Protocol 30 host RPC simulation** (`node scripts/testnet_prove.mjs` -> `evidence/testnet/benchmark.json`):

| Scheme / Operation | pk (B) | sig (B) | Host CPU insns | Read (B) | Write (B) | `minResourceFee` (stroops) |
|--------------------|--------|---------|----------------|----------|-----------|----------------------------|
| `Ed25519` (worker `settle_invoice`) | 32 | 64 | 3,252,928 | 144 | 4,500 | 136,523 |
| `Ed25519` (source `deposit_muxed`) | 32 | 64 | 1,257,476 | 144 | 524 | 71,248 |
| `ML-DSA-44 + Ed25519` (root `set_budget`) | 1,312 | 2,420 | 4,376,131 | 0 | 2,032 | 18,711 |
| `ML-DSA-65 + Ed25519` (root `set_budget`) | 1,952 | 3,309 | 5,434,634 | 0 | 2,672 | 21,427 |
| `ML-DSA-87 + Ed25519` (root `set_budget`) | 2,592 | 4,627 | 7,162,893 | 0 | 3,312 | 25,372 |

No host number is estimated; every host row comes directly from live `simulateTransaction` on `https://soroban-testnet.stellar.org`.

## Testnet status (Live Verified — Protocol 30)

Executed via `node scripts/testnet_prove.mjs` against `https://soroban-testnet.stellar.org` (`protocolVersion: 30`, ledgers `6251274–6251294`). Full machine-readable evidence is committed at `evidence/testnet/proof.json` and `evidence/testnet/benchmark.json`:

- `aegis-fleet`: `CBMBGYD2HIDSVDKGFU5LOGUJ4YXBDWTJBRVJUDWY7VVXQ2LJJYPLEHYL`
- `aegis-merchant`: `CC3PT75EHTTQCM2VOAJ7XFQM2EXBYW7MXQG3GGSQ6FLTCHYZCBATF27F`
- `aegis-vault-v1` (CAP-85 `ExternalRef`): `CC43Y5TUSU4F5QUQA67C57VVEEMLPAYEW4LLQNDG44FQISZ74MDIKX7B`
- `aegis-vault-v2` (CAP-85 `Pinned` opt-out): `CAO55C4JBOGTPPGA7Q52T2Q5XJCFMIQ4O6IDL5LFXEYR4CXSEZRMJBME`
- Worker A `settle_invoice #1`: `7310f4ad041d43221af48a402f87a68e421a66f63ce7bb2804ac75e175125ac6` (`SUCCESS`, ledger `6251286`, `feeCharged` `411014` stroops)
- Worker B duplicate `settle_invoice #1` (pre-freeze): `HostError: Error(Contract, #22)` (`AlreadyPaid`), `vault.spent` unchanged at `10000000`
- CAP-84 `deposit_muxed` `W...(id=42)`: `3d51a33193913e6d008b6f2bd8b486ce6239c70ad0aac1956dd79d13aa36c093` (ledger `6251287`)
- Root `approve_invoice #3` (unpaid target): `ed65a99e503c7df0627ea431b08521243500a0d83b582928f2e4212206899b92` (ledger `6251288`)
- Emergency `freeze_session`: `c61934d55f189a976afed8258b04cbd057c66aaee2bdd509b684cd02a5e432be` (`lastModifiedLedgerSeq == 6251289`), followed by post-freeze Worker B rejection on unpaid invoice #3: `HostError: Error(Contract, #15)` (`SessionFrozen`)
- CAP-85 `extend_executable_ref_ttl`: `76ac24dadd8f97fc392e26136b051948bdf24043d290342161dc5e448d0d42dd` (`liveUntilLedgerSeq` `6372238` -> `6382239`, ledger `6251290`)
- CAP-85 `detach_to_pinned_wasm`: `32d1deecddf84766f2a6135a0066ea25e928ecd7fcc5f20f746900c9af4eb23e` (`Attached` -> `Pinned`, ledger `6251291`)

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

- **Live Testnet contracts.** Deployed contracts run on Stellar Testnet with zero-value Testnet XLM; Testnet state resets periodically on Stellar protocol resets.
- **Offline fixture.** `tests/fixtures/state.json` is Testnet-shaped and marked as a fixture for deterministic CI dry-runs.
- **Browser mirror.** `apps/web` runs the same `@aegispq/sdk` policy evaluator locally, while the Soroban contract re-checks every condition on-chain.
- **`AEGISPQ_OFFLINE=1` option.** `./tests/verify_judges.sh` verifies `evidence/testnet/proof.json` against live Testnet RPC unless `AEGISPQ_OFFLINE=1` or network is unreachable.
- **Protocol 30 dependency.** Contracts pin `soroban-sdk = "=30.0.0"`; the wasm build requires `stellar-cli >= 30.0.0`.
- **Receipts are merchant-side.** A malicious merchant could refuse to record a receipt; the vault's paid state and the token transfer still prove the debit. Recovery assumes the merchant contract was invoked in the same settlement.
