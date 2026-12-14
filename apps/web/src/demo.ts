/**
 * Offline vertical slice used by the web app.
 *
 * The functions here call the same `evaluateSettlement` and state parsers the
 * CLI and MCP server use. A mutation is a local mirror of what the contract
 * would do; it never claims that a transaction happened.
 */

import {
  evaluateSettlement,
  settlementContext,
  windowAfter,
  type PolicyDecision,
  type VaultStateFile,
} from "@aegispq/sdk";

/** Fixed identities used by the offline panels. Not chain records. */
export const DEMO_VAULT_V1 =
  "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
/** A second vault, used to prove a signature bound to v1 fails under v2. */
export const DEMO_VAULT_V2 =
  "CABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGCK3";
export const DEMO_INVOICE_ID = 1n;
export const DEMO_LEDGER_SEQUENCE = 1000;
export const DEMO_LEDGER_TIME = 1_700_000_000n;
/** Testnet XLM Stellar Asset Contract address used by the fixture. */
export const XLM_SAC_TESTNET =
  "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

export {
  MERCHANT,
  TOKEN,
  VAULT,
  WORKER_A,
  WORKER_B,
} from "./fixture.js";

export interface SettlementStep {
  worker: string;
  invoiceId: string;
  decision: PolicyDecision;
  spentBefore: string;
  spentAfter: string;
  budget: string;
  note: string;
}

export interface LocalSettlement {
  state: VaultStateFile;
  step: SettlementStep;
}

function clone(state: VaultStateFile): VaultStateFile {
  return JSON.parse(JSON.stringify(state)) as VaultStateFile;
}

/** Evaluate one settlement exactly the way the contract orders its checks. */
export function decide(
  state: VaultStateFile,
  worker: string,
  invoiceId: bigint,
): { decision: PolicyDecision; amount: bigint; token: string } {
  const invoice = state.invoices.find(
    (entry) => BigInt(entry.invoiceId) === invoiceId,
  );
  const amount = invoice ? BigInt(invoice.amount) : 0n;
  const token = invoice?.token ?? state.token;
  const merchant = invoice?.merchant ?? "";
  const decision = evaluateSettlement(
    { worker, merchant, invoiceId, token, amount },
    settlementContext({ state, merchant, invoiceId, worker }),
  );
  return { decision, amount, token };
}

/**
 * Apply one allowed settlement to the local mirror.
 *
 * A denied request returns the state unchanged. That is the same observable
 * outcome as the contract: a rejected invocation rolls back every write.
 */
export function settleLocally(
  state: VaultStateFile,
  worker: string,
  invoiceId: bigint,
): LocalSettlement {
  const { decision, amount, token } = decide(state, worker, invoiceId);
  const spentBefore = BigInt(state.spent);
  if (!decision.allowed) {
    return {
      state,
      step: {
        worker,
        invoiceId: invoiceId.toString(),
        decision,
        spentBefore: spentBefore.toString(),
        spentAfter: spentBefore.toString(),
        budget: state.budget,
        note: "rolled back: budget, invoice and receipt are unchanged",
      },
    };
  }

  const next = clone(state);
  const invoice = next.invoices.find(
    (entry) => BigInt(entry.invoiceId) === invoiceId,
  );
  if (!invoice) throw new Error("invoice disappeared between checks");
  const now = BigInt(next.ledgerTimestamp);
  invoice.status = "Paid";
  invoice.paidAt = now.toString();
  next.spent = (spentBefore + amount).toString();

  const session = next.sessions.find((entry) => entry.delegate === worker);
  if (session) {
    const window = windowAfter(
      {
        delegate: session.delegate,
        perTxCap: BigInt(session.perTxCap),
        epochLimit: BigInt(session.epochLimit),
        windowStart: BigInt(session.windowStart),
        windowSpent: BigInt(session.windowSpent),
        allowedTokens: session.allowedTokens,
        allowedDestinations: session.allowedDestinations,
        expiryLedger: session.expiryLedger,
        frozen: session.frozen,
        revoked: session.revoked,
      },
      now,
      amount,
    );
    session.windowStart = window.windowStart.toString();
    session.windowSpent = window.windowSpent.toString();
  }

  next.receipts = [
    ...(next.receipts ?? []),
    {
      payerVault: next.vault,
      invoiceId: invoiceId.toString(),
      token,
      amount: amount.toString(),
      firstSeenAt: now.toString(),
    },
  ];

  return {
    state: next,
    step: {
      worker,
      invoiceId: invoiceId.toString(),
      decision,
      spentBefore: spentBefore.toString(),
      spentAfter: next.spent,
      budget: next.budget,
      note: "settled locally in the evidence mirror: one debit, one merchant receipt",
    },
  };
}

/** Freeze or unfreeze a delegate session in the local mirror. */
export function freezeLocally(
  state: VaultStateFile,
  worker: string,
  frozen: boolean,
): VaultStateFile {
  const next = clone(state);
  const session = next.sessions.find((entry) => entry.delegate === worker);
  if (!session) throw new Error(`no session for ${worker}`);
  session.frozen = frozen;
  return next;
}

/** Revoke a delegate session in the local mirror. Revocation is permanent. */
export function revokeLocally(
  state: VaultStateFile,
  worker: string,
): VaultStateFile {
  const next = clone(state);
  const session = next.sessions.find((entry) => entry.delegate === worker);
  if (!session) throw new Error(`no session for ${worker}`);
  session.frozen = true;
  session.revoked = true;
  return next;
}

export interface SessionPlan {
  fn: "register_session";
  delegate: string;
  perTxCap: string;
  epochLimit: string;
  allowedTokens: string[];
  allowedDestinations: string[];
  expiryLedger: number;
  checks: string[];
}

/** Build the delegation policy a root owner would sign. */
export function sessionPlan(params: {
  delegate: string;
  perTxCap: bigint;
  epochLimit: bigint;
  allowedTokens: string[];
  allowedDestinations: string[];
  expiryLedger: number;
  highValueThreshold: bigint;
}): SessionPlan {
  const checks: string[] = [];
  if (params.perTxCap <= 0n) checks.push("per-transaction cap must be positive");
  if (params.epochLimit <= 0n) checks.push("epoch limit must be positive");
  if (params.perTxCap > params.epochLimit) {
    checks.push("per-transaction cap cannot exceed the epoch limit");
  }
  if (params.allowedTokens.length === 0) {
    checks.push("at least one token must be allowlisted");
  }
  if (params.allowedDestinations.length === 0) {
    checks.push("at least one destination must be allowlisted");
  }
  if (params.expiryLedger <= 0) {
    checks.push("expiry ledger must be a positive ledger sequence");
  }
  if (params.perTxCap > params.highValueThreshold) {
    checks.push(
      "a delegate cap above the high-value threshold cannot be exercised: root is required above it",
    );
  }
  return {
    fn: "register_session",
    delegate: params.delegate,
    perTxCap: params.perTxCap.toString(),
    epochLimit: params.epochLimit.toString(),
    allowedTokens: params.allowedTokens,
    allowedDestinations: params.allowedDestinations,
    expiryLedger: params.expiryLedger,
    checks,
  };
}

/** Two workers race for one approved invoice. Exactly one debit survives. */
export function twoWorkerRun(state: VaultStateFile): {
  state: VaultStateFile;
  steps: SettlementStep[];
  guaranteeHolds: boolean;
} {
  const first = settleLocally(state, state.sessions[0]?.delegate ?? "", 1n);
  const second = settleLocally(first.state, state.sessions[1]?.delegate ?? "", 1n);
  const debits = (second.state.receipts ?? []).filter(
    (receipt) => receipt.invoiceId === "1",
  );
  return {
    state: second.state,
    steps: [first.step, second.step],
    guaranteeHolds: debits.length === 1,
  };
}

/** Stellar amounts are integer stroops; display XLM without losing precision. */
export function stroopsToXlm(stroops: string | bigint): string {
  const value = typeof stroops === "bigint" ? stroops : BigInt(stroops);
  const whole = value / 10_000_000n;
  const fraction = (value % 10_000_000n).toString().padStart(7, "0");
  return `${whole}.${fraction} XLM (Testnet)`;
}

export function shortAddress(address: string): string {
  if (address.length <= 16) return address;
  return `${address.slice(0, 8)}…${address.slice(-6)}`;
}
