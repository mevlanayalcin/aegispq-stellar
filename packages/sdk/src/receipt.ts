/**
 * Machine readable evidence.
 *
 * A receipt is deliberately boring: one invoice identity, one debit, one
 * merchant credit. The checker below refuses a bundle with two paid records for
 * the same `(vault, merchant, invoice id)` regardless of which worker produced
 * them or how the two records were signed.
 */

import type { SettlementResult } from "./decode.js";

export interface SettlementReceipt {
  schema: "aegispq.settlement.v1";
  network: string;
  vault: string;
  merchant: string;
  invoiceId: string;
  destination: string;
  token: string;
  amount: string;
  paidAt: string;
  /** Vault budget before and after, in stroops. */
  budget: string;
  spentAfter: string;
  remaining: string;
  /** Ledger sequence and hash are filled by the submitter when available. */
  ledger?: number;
  txHash?: string;
  worker: string;
  /** Fees are reported separately from the invoice amount. */
  feeStroops?: string;
}

export function settlementReceipt(params: {
  network: string;
  vault: string;
  worker: string;
  settlement: SettlementResult;
  ledger?: number;
  txHash?: string;
  feeStroops?: string;
}): SettlementReceipt {
  const { settlement } = params;
  return {
    schema: "aegispq.settlement.v1",
    network: params.network,
    vault: params.vault,
    merchant: settlement.merchant,
    invoiceId: settlement.invoiceId.toString(),
    destination: settlement.destination,
    token: settlement.token,
    amount: settlement.amount.toString(),
    paidAt: settlement.paidAt.toString(),
    budget: settlement.budget.toString(),
    spentAfter: settlement.spentAfter.toString(),
    remaining: (settlement.budget - settlement.spentAfter).toString(),
    ...(params.ledger === undefined ? {} : { ledger: params.ledger }),
    ...(params.txHash === undefined ? {} : { txHash: params.txHash }),
    worker: params.worker,
    ...(params.feeStroops === undefined
      ? {}
      : { feeStroops: params.feeStroops }),
  };
}

/** Stable invoice identity: never amount, worker, nonce or transaction hash. */
export function invoiceIdentity(
  vault: string,
  merchant: string,
  invoiceId: bigint | string,
): string {
  return `${vault}/${merchant}/${invoiceId.toString()}`;
}

export interface PaidRecord {
  vault: string;
  merchant: string;
  invoiceId: string;
  worker?: string;
}

/**
 * Throws when a bundle contains more than one paid record for one invoice.
 * This is the repository-level statement of the product guarantee, used by the
 * evidence viewer and the integration smoke test.
 */
export function assertOneDebitPerInvoice(records: PaidRecord[]): void {
  const seen = new Map<string, PaidRecord>();
  for (const record of records) {
    const key = invoiceIdentity(record.vault, record.merchant, record.invoiceId);
    const previous = seen.get(key);
    if (previous) {
      throw new Error(
        `duplicate debit for ${key}: ${previous.worker ?? "unknown"} and ${record.worker ?? "unknown"}`,
      );
    }
    seen.set(key, record);
  }
}

/** The budget arithmetic the demo asserts, in stroops. */
export function expectBudgetAfter(params: {
  budget: bigint;
  amount: bigint;
  remaining: bigint;
}): void {
  const expected = params.budget - params.amount;
  if (params.remaining !== expected) {
    throw new Error(
      `budget invariant broken: expected ${expected} remaining, got ${params.remaining}`,
    );
  }
}
