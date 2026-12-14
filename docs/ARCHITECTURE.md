# AegisPQ architecture

AegisPQ is one invoice, two workers, one debit: an ML-DSA root owner approves a
merchant invoice, two independent delegated workers may try to settle it, and
the vault permits exactly one debit. The merchant writes its own receipt, so a
worker that lost the response can recover it without sharing a database.

## Layers

```
apps/web (static React + Vite)
        │  local keygen, FIPS 204 signing, policy mirror, muxed generator
        ▼
packages/sdk (@aegispq/sdk)
        │  domain separation, auth entries, XDR builders, policy, decode, receipts
        ├──────────────┐
        ▼              ▼
packages/cli      packages/mcp
(human operator)  (AI agent, policy-bounded)
        └──────┬───────┘
               ▼
     Stellar Testnet · Protocol 30
     ┌──────────────┐   ┌────────────────────┐
     │ aegis-fleet  │──▶│ shared executable  │
     │ CAP-85       │   │ ref "aegis-vault-v1"│
     └──────┬───────┘   └─────────┬──────────┘
            │ deploys              │
            ▼                      ▼
     ┌──────────────┐      ┌──────────────────┐
     │ aegis-vault  │      │ aegis-merchant   │
     │ root ML-DSA  │      │ write-once       │
     │ + AND-mode   │─────▶│ receipt per      │
     │ CAP-71/84    │      │ (vault, invoice) │
     └──────────────┘      └──────────────────┘
```

## Trust boundaries

- The root ML-DSA key never reaches an agent. It lives in the owner's browser,
  CLI keystore (`0600`) or an HSM. The MCP server only loads a worker key.
- The worker is an ordinary Stellar account. The host verifies its Ed25519
  authorization entry; the vault enforces the delegate session on top.
- The merchant contract is a separate trust domain. Its receipt is the recovery
  record when two workers race and one response is lost.
- The web app is a mirror and an inspector. It is not a security boundary; the
  contract re-checks every condition.

## What makes a signature valid

The FIPS 204 context binds a signature to the network id, the exact vault
address and the protocol tag:

```
sha256(network_id ‖ Address.toScVal(vault).toXDR() ‖ "AegisPQ:v1")
```

The root signs `"AegisPQ:auth:v1" ‖ level_tag ‖ signature_payload`, where
`signature_payload` is the host's 32-byte authorization hash. The Ed25519
co-signer signs the same message. A signature made for Dsa65 cannot verify under
Dsa44, on another network, or against another vault.

## The vertical slice

1. The owner signs `approve_invoice(merchant, id, token, amount, deadline, agents)`.
2. The owner registers a delegate session with per-transaction cap, fixed 24h
   epoch limit, token/destination allowlists and an expiry ledger.
3. Worker A signs `settle_invoice(worker, muxed_merchant, id, amount)`; the vault
   transfers through the token SAC to `<merchant, id>`, marks the invoice paid,
   increments `spent`, calls `aegis-merchant::record_receipt`, and emits
   `InvoiceSettled`. (Note: direct SAC `transfer` invocations authorized via root
   or CAP-71 `__check_auth` mark the invoice paid inside `aegis-vault` without
   invoking `record_receipt` or emitting `InvoiceSettled`.)
4. Worker B retries the same invoice; the vault returns `AlreadyPaid (22)` and no
   second transfer happens.
5. Worker B reads the merchant receipt `(vault, id)` and learns the settlement
   succeeded.

The full sequence is covered by `contracts/aegis-vault/src/test.rs` and the
offline mirror in `apps/web/src/demo.ts`.
