import { describe, expect, it } from "vitest";
import {
  EPOCH_WINDOW_SECS,
  evaluateSettlement,
  remainingAfter,
  windowAfter,
  type Invoice,
  type Session,
  type SettlementContext,
  type VaultPolicyState,
} from "../src/index.js";

const XLM = 10_000_000n;
const VAULT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
const MERCHANT = "CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const TOKEN = "CDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
const WORKER_A = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
const WORKER_B = "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const NOW = 1_700_000_000n;

function invoice(overrides: Partial<Invoice> = {}): Invoice {
  return {
    merchant: MERCHANT,
    invoiceId: 1n,
    token: TOKEN,
    amount: 2n * XLM,
    deadline: NOW + 86_400n,
    agents: [WORKER_A, WORKER_B],
    status: "Approved",
    paidAt: 0n,
    ...overrides,
  };
}

function session(overrides: Partial<Session> = {}): Session {
  return {
    delegate: WORKER_A,
    perTxCap: 2n * XLM,
    epochLimit: 10n * XLM,
    windowStart: NOW,
    windowSpent: 0n,
    allowedTokens: [TOKEN],
    allowedDestinations: [MERCHANT],
    expiryLedger: 10_000,
    frozen: false,
    revoked: false,
    ...overrides,
  };
}

function vault(overrides: Partial<VaultPolicyState> = {}): VaultPolicyState {
  return {
    budget: 10n * XLM,
    spent: 0n,
    highValueThreshold: 5n * XLM,
    token: TOKEN,
    ...overrides,
  };
}

function context(overrides: Partial<SettlementContext> = {}): SettlementContext {
  return {
    now: NOW,
    ledgerSequence: 100,
    invoice: invoice(),
    session: session(),
    vault: vault(),
    ...overrides,
  };
}

describe("settlement policy: one invoice, two workers, one debit", () => {
  it("lets worker A settle the invoice and leaves 8 XLM", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context(),
    );
    expect(decision).toEqual({ allowed: true });
    expect(remainingAfter(vault(), 2n * XLM)).toBe(8n * XLM);
  });

  it("refuses worker B's retry after worker A settled", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_B,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ invoice: invoice({ status: "Paid", paidAt: NOW }) }),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) {
      expect(decision.code).toBe("AlreadyPaid");
      expect(decision.numeric).toBe(22);
    }
  });

  it("still allows a distinct approved invoice", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_B,
        merchant: MERCHANT,
        invoiceId: 2n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ invoice: invoice({ invoiceId: 2n }) }),
    );
    expect(decision.allowed).toBe(true);
  });

  it("keys identity by merchant and invoice id, not amount or worker", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_B,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ invoice: invoice({ invoiceId: 9n }) }),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) expect(decision.code).toBe("InvoiceNotFound");
  });

  it("reports a missing invoice as not payable", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 3n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ invoice: null }),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) expect(decision.code).toBe("InvoiceNotFound");
  });
});

describe("settlement policy: invoice terms", () => {
  it("refuses a changed amount", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 3n * XLM,
      },
      context(),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) expect(decision.code).toBe("AmountMismatch");
  });

  it("refuses a wrong asset", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: "CEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE",
        amount: 2n * XLM,
      },
      context(),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) expect(decision.code).toBe("WrongAsset");
  });

  it("refuses an expired approval", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ now: NOW + 86_401n }),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) expect(decision.code).toBe("InvoiceExpired");
  });

  it("refuses a revoked invoice before settlement", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ invoice: invoice({ status: "Revoked" }) }),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) expect(decision.code).toBe("InvoiceRevoked");
  });

  it("refuses a worker that is not an agent on the invoice", () => {
    const decision = evaluateSettlement(
      {
        worker: "GCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context(),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) {
      expect(decision.code).toBe("AgentNotAuthorizedForInvoice");
    }
  });
});

describe("settlement policy: session envelope", () => {
  it("enforces the per transaction cap at the boundary", () => {
    const atCap = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ session: session({ perTxCap: 2n * XLM }) }),
    );
    expect(atCap.allowed).toBe(true);

    const overCap = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ session: session({ perTxCap: 1n * XLM }) }),
    );
    expect(overCap.allowed).toBe(false);
    if (!overCap.allowed) expect(overCap.code).toBe("PerTxCapExceeded");
  });

  it("enforces the 24 hour window at the boundary", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({
        session: session({ windowSpent: 8n * XLM, epochLimit: 10n * XLM }),
      }),
    );
    expect(decision.allowed).toBe(true);

    const over = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({
        session: session({ windowSpent: 9n * XLM, epochLimit: 10n * XLM }),
      }),
    );
    expect(over.allowed).toBe(false);
    if (!over.allowed) expect(over.code).toBe("EpochLimitExceeded");
  });

  it("resets only when the fixed 24-hour window has actually elapsed", () => {
    const before = windowAfter(session({ windowSpent: 9n * XLM }), NOW + 1n, 2n * XLM);
    expect(before.windowSpent).toBe(11n * XLM);
    const after = windowAfter(
      session({ windowSpent: 9n * XLM }),
      NOW + EPOCH_WINDOW_SECS,
      2n * XLM,
    );
    expect(after.windowSpent).toBe(2n * XLM);
    expect(after.windowStart).toBe(NOW + EPOCH_WINDOW_SECS);
  });

  it("fails closed for frozen, revoked and expired sessions", () => {
    for (const overrides of [
      { frozen: true },
      { revoked: true },
      { expiryLedger: 99 },
    ] as Partial<Session>[]) {
      const decision = evaluateSettlement(
        {
          worker: WORKER_A,
          merchant: MERCHANT,
          invoiceId: 1n,
          token: TOKEN,
          amount: 2n * XLM,
        },
        context({ session: session(overrides) }),
      );
      expect(decision.allowed).toBe(false);
    }
  });

  it("reports SessionFrozen before AlreadyPaid to match contract check order", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({
        invoice: {
          merchant: MERCHANT,
          invoiceId: 1n,
          token: TOKEN,
          amount: 2n * XLM,
          deadline: NOW + 3600n,
          agents: [WORKER_A],
          status: "Paid",
          paidAt: NOW,
        },
        session: session({ frozen: true }),
      }),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) {
      expect(decision.code).toBe("SessionFrozen");
      expect(decision.numeric).toBe(15);
    }
  });

  it("requires the token and destination allowlists", () => {
    const badToken = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ session: session({ allowedTokens: [] }) }),
    );
    expect(badToken.allowed).toBe(false);
    if (!badToken.allowed) expect(badToken.code).toBe("TokenNotAllowed");

    const badDestination = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ session: session({ allowedDestinations: [] }) }),
    );
    expect(badDestination.allowed).toBe(false);
    if (!badDestination.allowed) {
      expect(badDestination.code).toBe("DestinationNotAllowed");
    }
  });

  it("refuses a delegated settlement above the high value threshold", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({
        vault: vault({ highValueThreshold: 1n * XLM }),
        session: session({ perTxCap: 10n * XLM }),
      }),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) expect(decision.code).toBe("HighValueRequiresRoot");
  });
});

describe("settlement policy: budget", () => {
  it("refuses a payment that would exceed the vault budget", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ vault: vault({ spent: 9n * XLM }) }),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) expect(decision.code).toBe("BudgetExceeded");
  });

  it("allows the exact budget boundary", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ vault: vault({ spent: 8n * XLM }) }),
    );
    expect(decision.allowed).toBe(true);
    expect(remainingAfter(vault({ spent: 8n * XLM }), 2n * XLM)).toBe(0n);
  });

  it("denies settlements when no session is registered (SessionNotFound)", () => {
    const decision = evaluateSettlement(
      {
        worker: WORKER_A,
        merchant: MERCHANT,
        invoiceId: 1n,
        token: TOKEN,
        amount: 2n * XLM,
      },
      context({ session: null }),
    );
    expect(decision.allowed).toBe(false);
    if (!decision.allowed) {
      expect(decision.code).toBe("SessionNotFound");
      expect(decision.numeric).toBe(13);
    }
  });
});
