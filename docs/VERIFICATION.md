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

All contract WASM builds and tests ran with `stellar` installed on `PATH`. On a cold Cargo cache, run `cargo fetch --locked` once before running `cargo test --workspace --offline`.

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
(683 modules, `dist/assets/index-*.js` 812.36 kB / 190.71 kB gzip).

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
| `Ed25519` (worker `settle_invoice`) | 32 | 64 | 3,245,523 | 144 | 4,500 | 137,693 |
| `Ed25519` (source `deposit_muxed`) | 32 | 64 | 1,257,546 | 144 | 524 | 71,842 |
| `ML-DSA-44 + Ed25519` (root `set_budget`) | 1,312 | 2,420 | 4,375,578 | 0 | 2,032 | 18,712 |
| `ML-DSA-65 + Ed25519` (root `set_budget`) | 1,952 | 3,309 | 5,434,653 | 0 | 2,672 | 21,428 |
| `ML-DSA-87 + Ed25519` (root `set_budget`) | 2,592 | 4,627 | 7,162,340 | 0 | 3,312 | 25,373 |

No host number is estimated; every host row comes directly from live `simulateTransaction` on `https://soroban-testnet.stellar.org`.

## Testnet status (Live Verified — Protocol 30)

Executed via `node scripts/testnet_prove.mjs` against `https://soroban-testnet.stellar.org` (`protocolVersion: 30`, ledgers `6251655–6251675`). Committed `evidence/testnet/proof.json` and `evidence/testnet/benchmark.json` are unmodified byte-for-byte generator output; `simulation.error` strings are stored verbatim (Protocol 30 returns single-line `"HostError: Error(Contract, #22)"` / `"HostError: Error(Contract, #15)"` without diagnostic event trailers, while `--self-check` also validates multi-line parsing).

- `aegis-fleet`: `CAHANQELPRTDIBEKCM2BS4DIFG2I5KHF37I6UBRKSEW2WVORD63M3JL6`
- `aegis-merchant`: `CDUZ43FLNKYXXJYJLNCSKZA2BZVIRK5FD44YH77QEKJS2BYEXGL3XR64`
- `aegis-vault-v1` (CAP-85 `ExternalRef`): `CBE4E2KXLYMI7Y62EEXT2BDRG3TTTGTAHGSQMZHUME6PJ7GKLHGMSTUU`
- `aegis-vault-v2` (CAP-85 `Pinned` opt-out): `CDS54I47M25S73WHMONJLZTNPXR3JUWCRDWTOK2RPQQCDAMYCZ5TKC4W`
- Worker A `settle_invoice #1`: `12e6f6f039ff864b6b6d0c850cbe1e454b04bceda12be230e443745f62735846` (`SUCCESS`, ledger `6251667`, `feeCharged` `415,205` stroops vs simulated `minResourceFee` `479,630` stroops; under Soroban Protocol 20+ fee refund rules, unused simulated write/rent budget is refunded at ledger close so final `feeCharged` is lower than `minResourceFee`)
- Worker B duplicate `settle_invoice #1` (pre-freeze): `HostError: Error(Contract, #22)` (`AlreadyPaid`), `vault.spent` unchanged at `10000000`
- CAP-84 `deposit_muxed` `W...(id=42)`: `b504451b1b6f0802599423e368ae107573acd72596333a2fd024a3557a3a993d` (ledger `6251668`)
- Root `approve_invoice #3` (unpaid target): `795b4a78256c406d0600dae5bd1d3ff04970f7e82ce53b25f9749f54ee4fbeeb` (ledger `6251669`)
- Emergency `freeze_session`: `f4001752a593c937ee6a8b009e90bb72d673275a6e0721e7af5940542f00d52c` (`lastModifiedLedgerSeq == 6251670`), followed by post-freeze Worker B rejection on unpaid invoice #3: `HostError: Error(Contract, #15)` (`SessionFrozen`)
- CAP-85 `extend_executable_ref_ttl`: `034aa3aca0b03cd15369438435516586efef6779a3057b3678623a65e5b585fb` (`liveUntilLedgerSeq` `6372619` -> `6382620`, ledger `6251671`)
- CAP-85 `detach_to_pinned_wasm`: `4e667f77221e7bb3b8064ec55769290d15886afc4ffe55641175d8ee1a88f312` (`Attached` -> `Pinned`, ledger `6251672`)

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

- **Live Testnet contracts & RPC retention.** Deployed contracts run on Stellar Testnet with zero-value Testnet XLM. Soroban Testnet RPC retains ~120,959 ledgers (~7 days) and Testnet resets periodically; `./tests/verify_judges.sh` and `scripts/collect-evidence.mjs` verify `evidence/testnet/proof.json` locally first, then dynamically look up `workerATxHash` on Soroban Testnet RPC with automatic Horizon Testnet archival fallback (`https://horizon-testnet.stellar.org`), reporting `SKIPPED` (never `PASS` or false `FAIL`) if both endpoints report `NOT_FOUND`/404, are unreachable, or `AEGISPQ_OFFLINE=1` is set.
- **Offline fixture.** `tests/fixtures/state.json` is Testnet-shaped and marked as a fixture for deterministic CI dry-runs.
- **Browser mirror.** `apps/web` runs the same `@aegispq/sdk` policy evaluator locally, while the Soroban contract re-checks every condition on-chain.
- **Protocol 30 dependency.** Contracts pin `soroban-sdk = "=30.0.0"`; the wasm build requires `stellar-cli >= 30.0.0`.
- **Receipts belong to `settle_invoice`.** A malicious merchant could refuse to record a receipt, and direct SAC `transfer` invocations via root or CAP-71 `__check_auth` mark the invoice `Paid` inside `aegis-vault` without invoking `aegis-merchant::record_receipt` or emitting `InvoiceSettled`. Recovery assumes settlement went through `settle_invoice`.
