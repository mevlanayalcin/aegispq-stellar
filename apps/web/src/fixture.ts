/**
 * Offline fixture for the browser demo.
 *
 * These are not chain records. They mirror the shape of the state file the CLI
 * writes after a real contract execution, so the policy code exercised in the
 * browser is the same code the CLI and MCP server run. The Testnet label is kept
 * on every amount because no real XLM moves in this view.
 */

import type { VaultStateFile } from "@aegispq/sdk";

export const VAULT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
export const MERCHANT = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526";
export const TOKEN = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";
export const WORKER_A = "GDWUSKGGFDI4FRXK5EBTRECZSVQSSWJHHJOGH6JWG3AUMFFMQ435DIAG";
export const WORKER_B = "GDFJHLAXAUMHA4OWPOB4P7YO72AQR2HMIUYFOXLXE2DZGM633K7HZDQP";

/** 10 XLM in stroops. Testnet XLM is not real money. */
export const BUDGET = 100_000_000n;
/** 2 XLM in stroops. */
export const INVOICE_AMOUNT = 20_000_000n;
/** 5 XLM in stroops. */
export const HIGH_VALUE = 50_000_000n;

export function fixtureState(): VaultStateFile {
  return {
    schema: "aegispq.state.v1",
    network: "offline fixture (Testnet-shaped, no chain data)",
    vault: VAULT,
    token: TOKEN,
    budget: BUDGET.toString(),
    spent: "0",
    highValueThreshold: HIGH_VALUE.toString(),
    ledgerSequence: 1000,
    ledgerTimestamp: "1700000000",
    invoices: [
      {
        merchant: MERCHANT,
        invoiceId: "1",
        token: TOKEN,
        amount: INVOICE_AMOUNT.toString(),
        deadline: "1700086400",
        agents: [WORKER_A, WORKER_B],
        status: "Approved",
        paidAt: "0",
      },
      {
        merchant: MERCHANT,
        invoiceId: "2",
        token: TOKEN,
        amount: INVOICE_AMOUNT.toString(),
        deadline: "1700086400",
        agents: [WORKER_A, WORKER_B],
        status: "Approved",
        paidAt: "0",
      },
    ],
    sessions: [
      {
        delegate: WORKER_A,
        perTxCap: INVOICE_AMOUNT.toString(),
        epochLimit: BUDGET.toString(),
        windowStart: "1700000000",
        windowSpent: "0",
        allowedTokens: [TOKEN],
        allowedDestinations: [MERCHANT],
        expiryLedger: 100_000,
        frozen: false,
        revoked: false,
      },
      {
        delegate: WORKER_B,
        perTxCap: INVOICE_AMOUNT.toString(),
        epochLimit: BUDGET.toString(),
        windowStart: "1700000000",
        windowSpent: "0",
        allowedTokens: [TOKEN],
        allowedDestinations: [MERCHANT],
        expiryLedger: 100_000,
        frozen: false,
        revoked: false,
      },
    ],
    receipts: [],
  };
}

export const BENCHMARK_URL = "./benchmarks.json";
export const EVIDENCE_URL = "./evidence.json";
