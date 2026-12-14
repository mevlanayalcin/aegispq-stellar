# AegisPQ

**One invoice, two workers, one debit.**

AegisPQ is an open-source, MIT-licensed Stellar project by
[@mevlanayalcin](https://github.com/mevlanayalcin). It is a post-quantum invoice
vault: an ML-DSA root owner approves a merchant invoice, delegated AI agents
settle it through CAP-71 sessions, and the vault permits **at most one
settlement of one approved merchant invoice**. Two workers may race; exactly one
debit survives, and the merchant keeps the independent receipt.

Everything here runs on **Stellar Testnet / Protocol 30**. Amounts are Testnet
XLM and have no market value. This repository does not hold a funded account and
does not submit transactions by itself.

## The guarantee

> Through this vault, one approved merchant invoice can be settled at most once.

It is enforced in the contract, not in a server:

- Invoice identity is `(vault, merchant, invoice_id)`. Amount, worker, nonce and
  transaction hash are not identity.
- `settle_invoice` checks `AlreadyPaid` before it touches a token; a rejected
  invocation rolls back every write.
- The merchant contract records a write-once receipt keyed by
  `(payer_vault, invoice_id)`, so a worker that lost the response can recover it.
- A duplicate bundle is refused by `assertOneDebitPerInvoice` in the SDK and by
  the contract's own state.

## What is in the box

| Path | What it does |
|------|--------------|
| `contracts/aegis-vault` | ML-DSA root (`Dsa44/65/87`), strict AND-mode Ed25519 co-signer, CAP-71 sessions, CAP-84 muxed deposits, invoice accounting, TTL strategy |
| `contracts/aegis-merchant` | write-once settlement receipt and merchant redemption |
| `contracts/aegis-fleet` | CAP-85 shared executable references, vault deployment, timelocked upgrades, per-vault opt-out |
| `packages/sdk` | `@aegispq/sdk`: FIPS 204 signing, domain separation, Soroban auth entries, XDR builders, policy mirror, muxed `W…`, receipts |
| `packages/cli` | `aegispq`: inspect, dry run, keygen, approve, session, settle, receipt, verify-receipt |
| `packages/mcp` | `aegispq-mcp`: four policy-bounded tools for AI agents; the agent never holds the root key |
| `apps/web` | static React + Vite evidence app: local keygen/signing, policy simulator, muxed generator, cost table, Testnet evidence viewer |
| `benches/protocol30-bench.mjs` | Ed25519 vs ML-DSA-44/65/87 authorization sizes and timings; host cost only from a real RPC simulation |
| `tests/verify_judges.sh` | PASS/FAIL/SKIPPED matrix for reviewers |
| `scripts/demo.sh` | one-command offline demo |
| `scripts/testnet_prove.mjs` | live Stellar Testnet Protocol 30 deploy, settlement proof and RPC host benchmark |
| `evidence/testnet/proof.json` | Verified live Stellar Testnet (Protocol 30) deployment, settlement, duplicate rejection, CAP-84/CAP-85 TXs |
| Live Dashboard | [https://mevlanayalcin.github.io/aegispq-stellar/](https://mevlanayalcin.github.io/aegispq-stellar/) |

## Quick start

Prerequisites: Node 22+, Rust 1.100.1, `wasm32v1-none`, and (for wasm builds)
`stellar-cli 30.0.1`.

```bash
git clone https://github.com/mevlanayalcin/aegispq-stellar
cd aegispq-stellar
npm install
./scripts/demo.sh
```

The demo builds the SDK, CLI, MCP server and web app, runs the contract tests and
the TypeScript tests, generates an owner keystore, dry-runs the policy against an
offline fixture, runs the two-worker slice and prints the Protocol 30 cost table.
To reproduce the live Stellar Testnet deployment yourself with a funded Testnet
key, run `node scripts/testnet_prove.mjs`.

For the reviewer matrix:

```bash
./tests/verify_judges.sh
```

Latest verified run (with live Testnet RPC + committed `evidence/testnet/proof.json`):

- 41 contract tests (`aegis-vault` 31, `aegis-merchant` 5, `aegis-fleet` 5) + `cargo clippy --all-targets -- -D warnings` clean
- 70 TypeScript tests (`@aegispq/sdk` 44, `@aegispq/cli` 10, `@aegispq/mcp` 11, `@aegispq/web` 5) + `threat-matrix.mjs` 18/18
- All 3 release WASMs (`vault` 38,683 B, `merchant` 6,864 B, `fleet` 12,958 B) uploaded, deployed and exercised live on Stellar Testnet Protocol 30

## Live Testnet proof (Stellar Protocol 30)

Executed against `https://soroban-testnet.stellar.org` (`protocolVersion: 30`, ledgers `6250946–6250965`) from personal deployer `GB7TTOXUFLORTNRRIH5FF665IXTPW2IU5OV5JO2GY7MTLHDP3MD4M4M5`. Full machine-readable record: [`evidence/testnet/proof.json`](evidence/testnet/proof.json).

### Deployed contracts

| Role | Contract ID | WASM SHA-256 / Link |
|------|-------------|---------------------|
| `aegis-fleet` (CAP-85 manager) | `CA7OKALU7W3ENGGYQDBAN4V2J2TEN6ZG5KLTDGWOULKHTM5HI2CO5SXQ` | [`5c0800ed...51f29`](https://stellar.expert/explorer/testnet/contract/CA7OKALU7W3ENGGYQDBAN4V2J2TEN6ZG5KLTDGWOULKHTM5HI2CO5SXQ) |
| `aegis-merchant` (receipt book) | `CBZUZGLNX2TTLH3A6MK6FIOUVOKKVSA3GUHXPZLTE76PXXIAP2LPJBTI` | [`7a6eb156...33ddc`](https://stellar.expert/explorer/testnet/contract/CBZUZGLNX2TTLH3A6MK6FIOUVOKKVSA3GUHXPZLTE76PXXIAP2LPJBTI) |
| `aegis-vault` v1 (`ExternalRef`) | `CDKZAASQ4R3RTMXKQ2IYH3DDQWZXYM6QWC5IFTLWTPWHFJYKZGFU2RJ3` | [`368b4aa6...2c9b1d`](https://stellar.expert/explorer/testnet/contract/CDKZAASQ4R3RTMXKQ2IYH3DDQWZXYM6QWC5IFTLWTPWHFJYKZGFU2RJ3) |
| `aegis-vault` v2 (`Pinned` opt-out) | `CAU7CMK66YITF3U4KHS7VXBRMSDMWDQOJGFSJXGCLA6WRUDXLLJPN2N2` | [`368b4aa6...2c9b1d`](https://stellar.expert/explorer/testnet/contract/CAU7CMK66YITF3U4KHS7VXBRMSDMWDQOJGFSJXGCLA6WRUDXLLJPN2N2) |
| Native XLM SAC | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` | [Stellar Expert](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |

### Key live Testnet transactions & verified invariants

| Step | Outcome | Ledger | Proof |
|------|---------|--------|-------|
| CAP-85 `register_executable("aegis-vault-v1")` | `SUCCESS` | 6250951 | [`2223b626...2e86`](https://stellar.expert/explorer/testnet/tx/2223b626b3ce56d3267a681981eda6f9929dba721291c53112a160cfc67d2e86) |
| CAP-85 `deploy_vault` v1 (`ExternalRef`) | `SUCCESS` | 6250952 | [`99b2a340...cbde`](https://stellar.expert/explorer/testnet/tx/99b2a340eaa40cf154b4d57e1f9e68c3ed48ea016a703cd408401aa73295cbde) |
| Root `approve_invoice #1` (ML-DSA-65 + Ed25519) | `SUCCESS` | 6250955 | [`5a02124d...5266`](https://stellar.expert/explorer/testnet/tx/5a02124d05632f737ab18010983ae807a0c0fec8a65e6b7ddca23bb8bcca5266) |
| **Worker A `settle_invoice #1` (10M stroops)** | `SUCCESS` | 6250959 | [`0999921d...a233`](https://stellar.expert/explorer/testnet/tx/0999921d9464c5dec8f1ae2d80cc75e8d2bd47f861fc228fed570a26507ea233) |
| **Worker B duplicate `settle_invoice #1`** | Rejected (`Error(Contract, #22)`) | RPC sim | `vault.spent == 10000000`, `merchant.balance == 10000000` |
| CAP-84 `deposit_muxed` to `W...` (`id=42`, 5M stroops) | `SUCCESS` | 6250960 | [`01f3cca4...56a`](https://stellar.expert/explorer/testnet/tx/01f3cca44a2a0baf1c57e4edf91a827ab322225edc9b4a3f6d52320dd7aab56a) |
| Same-ledger `freeze_session(Worker B, true)` | `SUCCESS` | 6250961 | [`d792cc07...908`](https://stellar.expert/explorer/testnet/tx/d792cc0799001eeff732bc6c6b38ea3cd4c1a47c339711c5dad0b6580ccfe908) |
| CAP-85 `detach_to_pinned_wasm` (vault v2 opt-out) | `SUCCESS` | 6250963 | [`fd423e0e...6e1`](https://stellar.expert/explorer/testnet/tx/fd423e0e743391db601161c94b5d0822be08538e081068145f45099275dc96e1) |

## Protocol 30 host cost benchmark (live Testnet RPC simulation)

Measured against deployed vaults (`evidence/testnet/benchmark.json`):

| Scheme / Operation | pk (B) | sig (B) | Host CPU insns | Write (B) | Min Fee (stroops) | Client sign / verify |
|--------------------|--------|---------|----------------|-----------|-------------------|----------------------|
| `Ed25519` (worker `settle_invoice`) | 32 | 64 | 3,252,928 | 4,500 | 135,665 | 0.265 ms / 1.115 ms |
| `ML-DSA-44 + Ed25519` (root `__check_auth` `set_budget`) | 1,312 | 2,420 | 4,375,559 | 2,032 | 18,681 | 1.234 ms / 0.643 ms |
| `ML-DSA-65 + Ed25519` (root `__check_auth` `set_budget`) | 1,952 | 3,309 | 5,434,634 | 2,672 | 21,397 | 0.792 ms / 0.591 ms |
| `ML-DSA-87 + Ed25519` (root `__check_auth` `set_budget`) | 2,592 | 4,627 | 7,162,321 | 3,312 | 25,342 | 1.783 ms / 0.703 ms |

Note: `Ed25519` row measures the full `settle_invoice` token transfer + receipt invocation (4,500 B write footprint); ML-DSA rows measure root `__check_auth` on `set_budget` across `Dsa44`, `Dsa65`, and `Dsa87` vaults deployed via `aegis-fleet`.

## The vertical slice

1. The owner signs `approve_invoice(merchant, id, token, amount, deadline, agents)`.
2. The owner registers a delegate session: per-transaction cap, rolling day
   limit, token destination allowlists and an expiry ledger.
3. Worker A signs `settle_invoice(worker, muxed_merchant, id, amount)`. The vault
   transfers through the token SAC to `<merchant, id>`, marks the invoice paid
   and increments `spent`.
4. Worker B retries the same invoice. The vault returns `AlreadyPaid (22)` and no
   second transfer happens.
5. Worker B reads the merchant receipt `(vault, id)` and learns the settlement
   succeeded.

The Rust test `one_invoice_two_workers_one_debit` asserts the balances, the
single SAC transfer event, the paid state, the duplicate error, the receipt and a
second distinct invoice. The TypeScript mirror reaches the same verdict in
`tests/vertical-slice.mjs`.

## Cryptography

- Root key: FIPS 204 ML-DSA-44/65/87, verified by the native host with a
  32-byte context.
- Context: `sha256(network_id ‖ Address.toScVal(vault).toXDR() ‖ "AegisPQ:v1")`.
- Signed message: `"AegisPQ:auth:v1" ‖ level_tag ‖ signature_payload`.
- Second factor: Ed25519 or secp256r1, always required for root actions. There is
  no OR-mode code path.
- Delegate sessions are enforced by the vault; the MCP server additionally caps
  every submission with its own per-transaction ceiling.

## Verification and evidence

- `cargo test --workspace --offline` — 41 tests (31 vault, 5 merchant, 5 fleet).
- `docs/THREAT_MODEL.md` — 18 threats, each naming a test that exists; checked by
  `node tests/threat-matrix.mjs`.
- `packages/sdk` — 44 vitest tests, including ML-DSA 44/65/87 roundtrips, the
  pinned domain vector, the auth-message vector, muxed `None` vs `0`, duplicate
  receipts and Ed25519 verification of owner authorization entries.
- `packages/cli` — 10 tests, `packages/mcp` — 11 tests, `apps/web` — 5 tests.
- `evidence/local/verification.json` — machine-readable record of the commands
  and their real output. A SKIPPED item is an environment gap, never a pass.

See `docs/VERIFICATION.md` for commands, outputs, edge cases and the exact
limitations of this worktree.

## License

MIT. See `LICENSE`.
