import { describe, expect, it } from "vitest";
import {
  decide,
  freezeLocally,
  revokeLocally,
  sessionPlan,
  settleLocally,
  stroopsToXlm,
  twoWorkerRun,
} from "../src/demo.js";
import {
  BUDGET,
  HIGH_VALUE,
  MERCHANT,
  TOKEN,
  WORKER_A,
  WORKER_B,
  fixtureState,
} from "../src/fixture.js";

describe("offline vertical slice", () => {
  it("lets one of two workers settle invoice 1 and refuses the duplicate", () => {
    const run = twoWorkerRun(fixtureState());
    expect(run.guaranteeHolds).toBe(true);
    expect(run.steps).toHaveLength(2);
    expect(run.steps[0]?.decision.allowed).toBe(true);
    const second = run.steps[1]?.decision;
    expect(second?.allowed).toBe(false);
    if (second && !second.allowed) {
      expect(second.code).toBe("AlreadyPaid");
      expect(second.numeric).toBe(22);
    }
    expect(run.state.spent).toBe("20000000");
    expect(run.state.receipts).toHaveLength(1);
    expect(run.state.invoices[0]?.status).toBe("Paid");
  });

  it("keeps budget and paid state unchanged when a duplicate is denied", () => {
    const first = settleLocally(fixtureState(), WORKER_A, 1n);
    const duplicate = settleLocally(first.state, WORKER_B, 1n);
    expect(duplicate.state).toBe(first.state);
    expect(duplicate.step.spentBefore).toBe(duplicate.step.spentAfter);
    expect(duplicate.step.decision.allowed).toBe(false);
  });

  it("denies a frozen and a revoked session before any transfer", () => {
    const frozen = freezeLocally(fixtureState(), WORKER_A, true);
    const frozenDecision = decide(frozen, WORKER_A, 1n).decision;
    expect(frozenDecision.allowed).toBe(false);
    if (!frozenDecision.allowed) expect(frozenDecision.code).toBe("SessionFrozen");

    const revoked = revokeLocally(fixtureState(), WORKER_A);
    const revokedDecision = decide(revoked, WORKER_A, 1n).decision;
    expect(revokedDecision.allowed).toBe(false);
    if (!revokedDecision.allowed) expect(revokedDecision.code).toBe("SessionRevoked");
  });

  it("builds a delegation plan bounded by the high-value threshold", () => {
    const plan = sessionPlan({
      delegate: WORKER_A,
      perTxCap: 20_000_000n,
      epochLimit: 100_000_000n,
      allowedTokens: [TOKEN],
      allowedDestinations: [MERCHANT],
      expiryLedger: 100_000,
      highValueThreshold: HIGH_VALUE,
    });
    expect(plan.fn).toBe("register_session");
    expect(plan.checks).toEqual([]);

    const tooWide = sessionPlan({
      delegate: WORKER_A,
      perTxCap: 60_000_000n,
      epochLimit: 100_000_000n,
      allowedTokens: [TOKEN],
      allowedDestinations: [MERCHANT],
      expiryLedger: 100_000,
      highValueThreshold: HIGH_VALUE,
    });
    expect(tooWide.checks.join(" ")).toMatch(/high-value/);
  });

  it("shows Testnet XLM without floating point", () => {
    expect(stroopsToXlm(BUDGET)).toBe("10.0000000 XLM (Testnet)");
    expect(stroopsToXlm(1n)).toBe("0.0000001 XLM (Testnet)");
  });
});
