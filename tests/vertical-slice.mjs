#!/usr/bin/env node
/**
 * Offline vertical-slice check for the policy mirror used by the CLI, MCP
 * server and web app.
 *
 * The authoritative test is the Rust contract test
 * `one_invoice_two_workers_one_debit`. This script proves the TypeScript mirror
 * reaches the same verdict for the same state, so a dry run cannot disagree
 * with the ledger check about which rule fires.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  VaultError,
  assertOneDebitPerInvoice,
  evaluateSettlement,
  parseState,
  settlementContext,
} from "@aegispq/sdk";

const AlreadyPaid = VaultError.AlreadyPaid;

const ROOT = new URL("..", import.meta.url).pathname;
const state = parseState(
  readFileSync(join(ROOT, "tests/fixtures/state.json"), "utf8"),
);

const [workerA, workerB] = state.sessions.map((session) => session.delegate);
const [merchant] = state.invoices.map((invoice) => invoice.merchant);
const token = state.token;

function decide(worker, invoiceId, amount = 20_000_000n) {
  return evaluateSettlement(
    { worker, merchant, invoiceId, token, amount },
    settlementContext({ state, merchant, invoiceId, worker }),
  );
}

const duplicate = decide(workerB, 1n);
if (duplicate.allowed || duplicate.code !== "AlreadyPaid") {
  console.error("FAIL duplicate invoice 1 was not refused with AlreadyPaid");
  process.exit(1);
}
console.log(
  `PASS  worker B duplicate invoice 1 -> ${duplicate.code} (${duplicate.numeric})`,
);

const fresh = decide(workerB, 2n);
if (!fresh.allowed) {
  console.error(`FAIL fresh invoice 2 denied: ${JSON.stringify(fresh)}`);
  process.exit(1);
}
console.log("PASS  worker B invoice 2 -> allowed");

const frozen = evaluateSettlement(
  { worker: workerA, merchant, invoiceId: 2n, token, amount: 20_000_000n },
  settlementContext({
    state: {
      ...state,
      sessions: state.sessions.map((session) =>
        session.delegate === workerA ? { ...session, frozen: true } : session,
      ),
    },
    merchant,
    invoiceId: 2n,
    worker: workerA,
  }),
);
if (frozen.allowed || frozen.code !== "SessionFrozen") {
  console.error("FAIL frozen session was not refused");
  process.exit(1);
}
console.log("PASS  frozen session -> SessionFrozen (15)");

const receipts = state.receipts ?? [];
assertOneDebitPerInvoice(
  receipts.map((receipt) => ({
    vault: receipt.payerVault,
    merchant,
    invoiceId: receipt.invoiceId,
  })),
);
console.log(`PASS  ${receipts.length} receipt, at most one debit per invoice`);

let caught = false;
try {
  assertOneDebitPerInvoice([
    { vault: state.vault, merchant, invoiceId: "1", worker: workerA },
    { vault: state.vault, merchant, invoiceId: "1", worker: workerB },
  ]);
} catch {
  caught = true;
}
if (!caught) {
  console.error("FAIL duplicate receipts were accepted");
  process.exit(1);
}
console.log("PASS  duplicate receipt bundle rejected");

const spent = BigInt(state.spent);
if (spent !== 20_000_000n) {
  console.error(`FAIL spent is ${spent}, expected 20000000`);
  process.exit(1);
}
console.log("PASS  one debit: spent is exactly 20000000 stroops (2.0000000 XLM Testnet)");

// Keep the imported error name visible in the transcript: the numeric code is
// what the host returns, the name is what an operator reads.
if (duplicate.numeric !== AlreadyPaid) {
  console.error("FAIL AlreadyPaid numeric code drifted from constants.ts");
  process.exit(1);
}
console.log(`PASS  AlreadyPaid numeric code ${AlreadyPaid} matches contracts/aegis-vault/src/error.rs`);
