/**
 * Offline vault state.
 *
 * The demo writes this file from a real contract execution, and the CLI reads
 * it to answer "would this payment be allowed?" without a network call. It is
 * the same shape the web evidence viewer renders, so a dry run and the viewer
 * cannot disagree about what the ledger said.
 */

import type {
  Invoice,
  InvoiceStatus,
  Session,
  SettlementContext,
  VaultPolicyState,
} from "./policy.js";

export interface InvoiceRecord {
  merchant: string;
  invoiceId: string;
  token: string;
  amount: string;
  deadline: string;
  agents: string[];
  status: InvoiceStatus;
  paidAt: string;
}

export interface SessionRecord {
  delegate: string;
  perTxCap: string;
  epochLimit: string;
  windowStart: string;
  windowSpent: string;
  allowedTokens: string[];
  allowedDestinations: string[];
  expiryLedger: number;
  frozen: boolean;
  revoked: boolean;
}

export interface ReceiptRecord {
  payerVault: string;
  merchant?: string;
  invoiceId: string;
  token: string;
  amount: string;
  firstSeenAt: string;
}

export interface VaultStateFile {
  schema: "aegispq.state.v1";
  network: string;
  vault: string;
  token: string;
  budget: string;
  spent: string;
  highValueThreshold: string;
  ledgerSequence: number;
  ledgerTimestamp: string;
  invoices: InvoiceRecord[];
  sessions: SessionRecord[];
  receipts?: ReceiptRecord[];
}

/**
 * Parse a state document. Kept free of `node:fs` so the same module runs in the
 * static web app; the CLI and MCP server read the file and pass the text here.
 */
export function parseState(json: string, source = "state"): VaultStateFile {
  const parsed = JSON.parse(json) as VaultStateFile;
  if (parsed.schema !== "aegispq.state.v1") {
    throw new Error(`${source} is not an aegispq.state.v1 file`);
  }
  return parsed;
}

export function findInvoice(
  state: VaultStateFile,
  merchant: string,
  invoiceId: bigint,
): Invoice | null {
  const record = state.invoices.find(
    (invoice) =>
      invoice.merchant === merchant && BigInt(invoice.invoiceId) === invoiceId,
  );
  if (!record) return null;
  return {
    merchant: record.merchant,
    invoiceId: BigInt(record.invoiceId),
    token: record.token,
    amount: BigInt(record.amount),
    deadline: BigInt(record.deadline),
    agents: record.agents,
    status: record.status,
    paidAt: BigInt(record.paidAt),
  };
}

export function findSession(
  state: VaultStateFile,
  delegate: string,
): Session | null {
  const record = state.sessions.find((session) => session.delegate === delegate);
  if (!record) return null;
  return {
    delegate: record.delegate,
    perTxCap: BigInt(record.perTxCap),
    epochLimit: BigInt(record.epochLimit),
    windowStart: BigInt(record.windowStart),
    windowSpent: BigInt(record.windowSpent),
    allowedTokens: record.allowedTokens,
    allowedDestinations: record.allowedDestinations,
    expiryLedger: record.expiryLedger,
    frozen: record.frozen,
    revoked: record.revoked,
  };
}

export function policyState(state: VaultStateFile): VaultPolicyState {
  return {
    budget: BigInt(state.budget),
    spent: BigInt(state.spent),
    highValueThreshold: BigInt(state.highValueThreshold),
    token: state.token,
  };
}

export function settlementContext(params: {
  state: VaultStateFile;
  merchant: string;
  invoiceId: bigint;
  worker: string;
}): SettlementContext {
  return {
    now: BigInt(params.state.ledgerTimestamp),
    ledgerSequence: params.state.ledgerSequence,
    invoice: findInvoice(params.state, params.merchant, params.invoiceId),
    session: findSession(params.state, params.worker),
    vault: policyState(params.state),
  };
}
