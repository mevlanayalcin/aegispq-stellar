/**
 * Off-chain mirror of the vault's settlement policy.
 *
 * This is a dry run, not a security boundary: the contract re-checks every
 * condition. The value of this module is that an agent can refuse an obviously
 * duplicate or over-budget payment before it asks anyone for a signature, and
 * that the demo can show the exact rule a real denial came from.
 */

import { EPOCH_WINDOW_SECS, VaultError, type VaultErrorName } from "./constants.js";

export type InvoiceStatus = "Approved" | "Paid" | "Revoked";

export interface Invoice {
  merchant: string;
  invoiceId: bigint;
  token: string;
  amount: bigint;
  deadline: bigint;
  agents: string[];
  status: InvoiceStatus;
  paidAt: bigint;
}

export interface Session {
  delegate: string;
  perTxCap: bigint;
  epochLimit: bigint;
  windowStart: bigint;
  windowSpent: bigint;
  allowedTokens: string[];
  allowedDestinations: string[];
  expiryLedger: number;
  frozen: boolean;
  revoked: boolean;
}

export interface SettlementRequest {
  /** Worker address that signs the settlement. */
  worker: string;
  /** Merchant address encoded in the muxed destination. */
  merchant: string;
  invoiceId: bigint;
  token: string;
  amount: bigint;
}

export interface VaultPolicyState {
  budget: bigint;
  spent: bigint;
  highValueThreshold: bigint;
  token: string;
}

export interface SettlementContext {
  now: bigint;
  ledgerSequence: number;
  invoice: Invoice | null;
  session: Session | null;
  vault: VaultPolicyState;
}

export type PolicyDecision =
  | { allowed: true }
  | {
      allowed: false;
      code: VaultErrorName;
      numeric: number;
      reason: string;
    };

function deny(code: VaultErrorName, reason: string): PolicyDecision {
  return { allowed: false, code, numeric: VaultError[code], reason };
}

/**
 * Evaluate exactly the checks the contract performs, in ledger order.
 *
 * `settle_invoice` loads and checks active session status (`SessionRevoked`,
 * `SessionFrozen`, `SessionExpired`) before `apply_settlement` inspects the
 * invoice (`AlreadyPaid`), matching contract error precedence on-chain.
 */
export function evaluateSettlement(
  request: SettlementRequest,
  context: SettlementContext,
): PolicyDecision {
  const { invoice, session, vault } = context;

  if (session) {
    if (session.revoked) {
      return deny("SessionRevoked", `session for ${session.delegate} is revoked`);
    }
    if (session.frozen) {
      return deny("SessionFrozen", `session for ${session.delegate} is frozen`);
    }
    if (context.ledgerSequence > session.expiryLedger) {
      return deny(
        "SessionExpired",
        `session expired at ledger ${session.expiryLedger}, current ledger is ${context.ledgerSequence}`,
      );
    }
  }

  if (!invoice) {
    return deny(
      "InvoiceNotFound",
      `no approved invoice for (${request.merchant}, ${request.invoiceId})`,
    );
  }
  if (
    invoice.merchant !== request.merchant ||
    invoice.invoiceId !== request.invoiceId
  ) {
    return deny(
      "InvoiceNotFound",
      `invoice identity is (${invoice.merchant}, ${invoice.invoiceId}), request was (${request.merchant}, ${request.invoiceId})`,
    );
  }
  if (invoice.status === "Paid") {
    return deny(
      "AlreadyPaid",
      `invoice (${invoice.merchant}, ${invoice.invoiceId}) was already settled at ${invoice.paidAt}`,
    );
  }
  if (invoice.status === "Revoked") {
    return deny("InvoiceRevoked", "the owner revoked this invoice before settlement");
  }
  if (context.now > invoice.deadline) {
    return deny(
      "InvoiceExpired",
      `invoice deadline ${invoice.deadline} passed at ${context.now}`,
    );
  }
  if (request.amount <= 0n) {
    return deny("NonPositiveAmount", "settlement amount must be positive");
  }
  if (request.amount !== invoice.amount) {
    return deny(
      "AmountMismatch",
      `approved amount is ${invoice.amount}, request was ${request.amount}`,
    );
  }
  if (request.token !== invoice.token || invoice.token !== vault.token) {
    return deny(
      "WrongAsset",
      `invoice and vault price in ${vault.token}; request used ${request.token}`,
    );
  }

  let windowSpent = 0n;
  if (session) {
    if (!invoice.agents.includes(request.worker)) {
      return deny(
        "AgentNotAuthorizedForInvoice",
        `${request.worker} is not an agent on invoice (${request.merchant}, ${request.invoiceId})`,
      );
    }
    if (!session.allowedTokens.includes(request.token)) {
      return deny("TokenNotAllowed", `${request.token} is not on the session token allowlist`);
    }
    if (!session.allowedDestinations.includes(request.merchant)) {
      return deny(
        "DestinationNotAllowed",
        `${request.merchant} is not on the session destination allowlist`,
      );
    }
    if (request.amount > session.perTxCap) {
      return deny(
        "PerTxCapExceeded",
        `amount ${request.amount} is above the per transaction cap ${session.perTxCap}`,
      );
    }
    if (request.amount > vault.highValueThreshold) {
      return deny(
        "HighValueRequiresRoot",
        `amount ${request.amount} is above the high value threshold ${vault.highValueThreshold}; a delegate may not move it`,
      );
    }
    windowSpent =
      context.now >= session.windowStart + EPOCH_WINDOW_SECS
        ? 0n
        : session.windowSpent;
    if (windowSpent + request.amount > session.epochLimit) {
      return deny(
        "EpochLimitExceeded",
        `window already spent ${windowSpent} of ${session.epochLimit}; this payment would exceed it`,
      );
    }
  }

  if (vault.spent + request.amount > vault.budget) {
    return deny(
      "BudgetExceeded",
      `spent ${vault.spent} + amount ${request.amount} exceeds budget ${vault.budget}`,
    );
  }

  return { allowed: true };
}

/** Budget remaining after a successful settlement. */
export function remainingAfter(
  vault: VaultPolicyState,
  amount: bigint,
): bigint {
  return vault.budget - (vault.spent + amount);
}

/**
 * The fixed 24-hour window a session will have after a settlement. A window is
 * not a calendar-day reset or sliding ring buffer: it starts at the first
 * settlement after the previous 86,400-second window expired, so up to 2x
 * epoch_limit may occur across a window boundary.
 */
export function windowAfter(
  session: Session,
  now: bigint,
  amount: bigint,
): { windowStart: bigint; windowSpent: bigint } {
  if (now >= session.windowStart + EPOCH_WINDOW_SECS) {
    return { windowStart: now, windowSpent: amount };
  }
  return {
    windowStart: session.windowStart,
    windowSpent: session.windowSpent + amount,
  };
}
