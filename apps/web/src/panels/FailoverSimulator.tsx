/**
 * Panel 3 — one invoice, two workers, one debit.
 *
 * Every verdict below comes from `evaluateSettlement` in the SDK, which mirrors
 * the vault's check order. The panel does not decide anything itself: it builds
 * a state, asks the policy module, and prints the contract error discriminant it
 * receives.
 */

import { useState } from "react";
import { evaluateSettlement, remainingAfter, windowAfter } from "@aegispq/sdk";
import type {
  Invoice,
  InvoiceStatus,
  PolicyDecision,
  Session,
  SettlementRequest,
  VaultPolicyState,
} from "@aegispq/sdk";
import {
  DEMO_INVOICE_ID,
  DEMO_LEDGER_SEQUENCE,
  DEMO_LEDGER_TIME,
  MERCHANT,
  WORKER_A,
  WORKER_B,
  XLM_SAC_TESTNET,
} from "../demo";
import { formatUnits, parseUnits, STROOPS_PER_UNIT, shorten } from "../format";
import { Banner, Chip, Field, Mono, Panel, Segmented, Stat, Toggle } from "../ui";

/** The invoice both workers want to settle. */
const INVOICE_AMOUNT = 25n * STROOPS_PER_UNIT;

/** Delegates may not move more than this; above it the root key must sign. */
const HIGH_VALUE_THRESHOLD = 5_000n * STROOPS_PER_UNIT;

const EPOCH_WINDOW = 86_400n;

const CHECK_ORDER = [
  "InvoiceNotFound",
  "AlreadyPaid",
  "InvoiceRevoked",
  "InvoiceExpired",
  "NonPositiveAmount",
  "AmountMismatch",
  "WrongAsset",
  "SessionRevoked",
  "SessionFrozen",
  "SessionExpired",
  "AgentNotAuthorizedForInvoice",
  "TokenNotAllowed",
  "DestinationNotAllowed",
  "PerTxCapExceeded",
  "HighValueRequiresRoot",
  "EpochLimitExceeded",
  "BudgetExceeded",
] as const;

type WorkerKey = "A" | "B";

interface Form {
  status: InvoiceStatus;
  worker: WorkerKey;
  allowanceA: string;
  allowanceB: string;
  perTxCap: string;
  epochSpent: string;
  frozen: boolean;
  revoked: boolean;
  budget: string;
  payment: string;
}

const INITIAL: Form = {
  status: "Approved",
  worker: "A",
  allowanceA: "100",
  allowanceB: "100",
  perTxCap: "50",
  epochSpent: "0",
  frozen: false,
  revoked: false,
  budget: "1000",
  payment: "25",
};

interface RaceRow {
  worker: WorkerKey;
  invoiceStatus: InvoiceStatus;
  vaultSpent: bigint;
  decision: PolicyDecision;
}

function workerAddress(worker: WorkerKey): string {
  return worker === "A" ? WORKER_A : WORKER_B;
}

function buildInvoice(status: InvoiceStatus): Invoice {
  return {
    merchant: MERCHANT,
    invoiceId: DEMO_INVOICE_ID,
    token: XLM_SAC_TESTNET,
    amount: INVOICE_AMOUNT,
    deadline: DEMO_LEDGER_TIME + EPOCH_WINDOW,
    agents: [WORKER_A, WORKER_B],
    status,
    paidAt: status === "Paid" ? DEMO_LEDGER_TIME - 600n : 0n,
  };
}

function buildSession(params: {
  worker: WorkerKey;
  perTxCap: bigint;
  epochLimit: bigint;
  windowSpent: bigint;
  frozen: boolean;
  revoked?: boolean;
}): Session {
  return {
    delegate: workerAddress(params.worker),
    perTxCap: params.perTxCap,
    epochLimit: params.epochLimit,
    windowStart: DEMO_LEDGER_TIME - 3_600n,
    windowSpent: params.windowSpent,
    allowedTokens: [XLM_SAC_TESTNET],
    allowedDestinations: [MERCHANT],
    expiryLedger: DEMO_LEDGER_SEQUENCE + 10_000,
    frozen: params.frozen,
    revoked: params.revoked ?? false,
  };
}

function buildRequest(worker: WorkerKey, amount: bigint): SettlementRequest {
  return {
    worker: workerAddress(worker),
    merchant: MERCHANT,
    invoiceId: DEMO_INVOICE_ID,
    token: XLM_SAC_TESTNET,
    amount,
  };
}

const ZERO_VAULT: VaultPolicyState = {
  budget: 1_000n * STROOPS_PER_UNIT,
  spent: 0n,
  highValueThreshold: HIGH_VALUE_THRESHOLD,
  token: XLM_SAC_TESTNET,
};

/**
 * The demo scenario, computed rather than scripted: worker A settles once, the
 * ledger records the debit, and worker B's attempt is then evaluated against
 * that same invoice.
 */
function runRace(): RaceRow[] {
  const sessionA = buildSession({
    worker: "A",
    perTxCap: 50n * STROOPS_PER_UNIT,
    epochLimit: 100n * STROOPS_PER_UNIT,
    windowSpent: 0n,
    frozen: false,
  });
  const sessionB = buildSession({
    worker: "B",
    perTxCap: 50n * STROOPS_PER_UNIT,
    epochLimit: 100n * STROOPS_PER_UNIT,
    windowSpent: 0n,
    frozen: false,
  });
  const invoice = buildInvoice("Approved");
  const request = buildRequest("A", INVOICE_AMOUNT);

  const first = evaluateSettlement(request, {
    now: DEMO_LEDGER_TIME,
    ledgerSequence: DEMO_LEDGER_SEQUENCE,
    invoice,
    session: sessionA,
    vault: ZERO_VAULT,
  });
  const settledVault: VaultPolicyState = first.allowed
    ? { ...ZERO_VAULT, spent: ZERO_VAULT.spent + INVOICE_AMOUNT }
    : ZERO_VAULT;
  const settledInvoice: Invoice = first.allowed
    ? { ...invoice, status: "Paid", paidAt: DEMO_LEDGER_TIME }
    : invoice;

  const second = evaluateSettlement(buildRequest("B", INVOICE_AMOUNT), {
    now: DEMO_LEDGER_TIME,
    ledgerSequence: DEMO_LEDGER_SEQUENCE,
    invoice: settledInvoice,
    session: sessionB,
    vault: settledVault,
  });

  return [
    {
      worker: "A",
      invoiceStatus: invoice.status,
      vaultSpent: settledVault.spent,
      decision: first,
    },
    {
      worker: "B",
      invoiceStatus: settledInvoice.status,
      vaultSpent: settledVault.spent,
      decision: second,
    },
  ];
}

export function FailoverSimulator() {
  const [form, setForm] = useState<Form>(INITIAL);
  const [race, setRace] = useState<RaceRow[] | null>(null);

  function update<K extends keyof Form>(key: K, value: Form[K]) {
    setForm((current) => ({ ...current, [key]: value }));
  }

  const allowance = parseUnits(form.worker === "A" ? form.allowanceA : form.allowanceB);
  const perTxCap = parseUnits(form.perTxCap);
  const epochSpent = parseUnits(form.epochSpent);
  const budget = parseUnits(form.budget);
  const payment = parseUnits(form.payment);

  const invalid =
    allowance === null || perTxCap === null || epochSpent === null || budget === null || payment === null;

  const session: Session | null =
    invalid
      ? null
      : buildSession({
          worker: form.worker,
          perTxCap: perTxCap ?? 0n,
          epochLimit: allowance ?? 0n,
          windowSpent: epochSpent ?? 0n,
          frozen: form.frozen,
          revoked: form.revoked,
        });
  const vault: VaultPolicyState | null = invalid
    ? null
    : { ...ZERO_VAULT, budget: budget ?? 0n };

  const decision: PolicyDecision | null =
    invalid || session === null || vault === null
      ? null
      : evaluateSettlement(buildRequest(form.worker, payment ?? 0n), {
          now: DEMO_LEDGER_TIME,
          ledgerSequence: DEMO_LEDGER_SEQUENCE,
          invoice: buildInvoice(form.status),
          session,
          vault,
        });

  const settledWindow =
    decision?.allowed === true && payment !== null && session !== null
      ? windowAfter(session, DEMO_LEDGER_TIME, payment)
      : null;
  const settledRemaining =
    decision?.allowed === true && payment !== null && vault !== null
      ? remainingAfter(vault, payment)
      : null;

  return (
    <Panel
      index="03"
      title="One Invoice, Two Workers, One Debit"
      kicker="Deterministic policy evaluation for the same invoice from two different delegates. The verdict is the contract's own error discriminant."
    >
      <div className="controls controls--dense">
        <Field label="Invoice status">
          <select
            className="input"
            value={form.status}
            onChange={(event) => update("status", event.target.value as InvoiceStatus)}
          >
            <option value="Approved">Approved</option>
            <option value="Paid">Paid</option>
            <option value="Revoked">Revoked</option>
          </select>
        </Field>

        <Segmented
          label="Settling worker"
          value={form.worker}
          options={[
            { value: "A", label: "Worker A" },
            { value: "B", label: "Worker B" },
          ]}
          onChange={(next) => update("worker", next)}
        />

        <Field label="Worker A allowance" hint="24h epoch limit, XLM">
          <input
            className="input"
            inputMode="decimal"
            value={form.allowanceA}
            onChange={(event) => update("allowanceA", event.target.value)}
          />
        </Field>

        <Field label="Worker B allowance" hint="24h epoch limit, XLM">
          <input
            className="input"
            inputMode="decimal"
            value={form.allowanceB}
            onChange={(event) => update("allowanceB", event.target.value)}
          />
        </Field>

        <Field label="Per-tx cap" hint="XLM">
          <input
            className="input"
            inputMode="decimal"
            value={form.perTxCap}
            onChange={(event) => update("perTxCap", event.target.value)}
          />
        </Field>

        <Field label="24h epoch spent" hint="XLM, current window">
          <input
            className="input"
            inputMode="decimal"
            value={form.epochSpent}
            onChange={(event) => update("epochSpent", event.target.value)}
          />
        </Field>

        <Field label="Vault budget" hint="XLM, unspent at evaluation time">
          <input
            className="input"
            inputMode="decimal"
            value={form.budget}
            onChange={(event) => update("budget", event.target.value)}
          />
        </Field>

        <Field label="Payment amount" hint={`invoice approves ${formatUnits(INVOICE_AMOUNT)} XLM`}>
          <input
            className="input"
            inputMode="decimal"
            value={form.payment}
            onChange={(event) => update("payment", event.target.value)}
          />
        </Field>

        <Toggle
          label="Session frozen"
          hint="owner froze the delegate, settlement must stop"
          checked={form.frozen}
          onChange={(next) => update("frozen", next)}
        />

        <Toggle
          label="Session revoked"
          hint="permanent: the delegate key is retired and settlement must stop"
          checked={form.revoked}
          onChange={(next) => update("revoked", next)}
        />

        <div className="controls__actions">
          <button
            type="button"
            className="button"
            onClick={() => {
              setForm(INITIAL);
              setRace(runRace());
            }}
          >
            Run Failover Race Simulation
          </button>
          <button
            type="button"
            className="button button--quiet"
            onClick={() => {
              setForm(INITIAL);
              setRace(null);
            }}
          >
            Reset to allowed
          </button>
        </div>
      </div>

      {invalid ? (
        <Banner tone="warn" title="Amount not readable">
          Amounts must be plain decimals with at most seven fraction digits. The evaluation is
          paused rather than run against a guessed value.
        </Banner>
      ) : null}

      {decision ? (
        <div className={`decision${decision.allowed ? " decision--ok" : " decision--bad"}`}>
          <div className="decision__head">
            <span className="decision__code">
              {decision.allowed ? "Allowed" : `${decision.code} (${decision.numeric})`}
            </span>
            <Chip tone={decision.allowed ? "ok" : "bad"}>
              {decision.allowed ? "settlement would proceed" : "contract aborts"}
            </Chip>
          </div>
          <p className="decision__reason">
            {decision.allowed
              ? `Every vault check passes for worker ${form.worker}. The debit is ${formatUnits(payment ?? 0n)} XLM; the invoice is marked paid at the ledger timestamp, and a second attempt on the same invoice identity fails on the already-paid check.`
              : decision.reason}
          </p>
          {decision.allowed && settledWindow !== null && settledRemaining !== null ? (
            <div className="stats">
              <Stat label="Debit" value={<Mono>{formatUnits(payment ?? 0n)} XLM</Mono>} />
              <Stat
                label="Window after"
                value={
                  <Mono>
                    {formatUnits(settledWindow.windowSpent)} / {formatUnits(allowance ?? 0n)} XLM
                  </Mono>
                }
              />
              <Stat
                label="Vault remaining"
                value={<Mono>{formatUnits(settledRemaining)} XLM</Mono>}
              />
            </div>
          ) : null}
        </div>
      ) : null}

      {race ? (
        <div className="readout">
          <div className="row row--between row--wrap">
            <h3 className="subhead">Failover race</h3>
            <span className="note">
              invoice <Mono>{DEMO_INVOICE_ID.toString()}</Mono> · merchant{" "}
              <Mono>{shorten(MERCHANT, 8, 6)}</Mono>
            </span>
          </div>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th scope="col">Order</th>
                  <th scope="col">Worker</th>
                  <th scope="col">Invoice state</th>
                  <th scope="col">Vault spent</th>
                  <th scope="col">Verdict</th>
                </tr>
              </thead>
              <tbody>
                {race.map((row, index) => (
                  <tr key={row.worker}>
                    <td className="num">
                      <Mono>{index + 1}</Mono>
                    </td>
                    <td>
                      <span className="tag">Worker {row.worker}</span>
                      <span className="note"> {shorten(workerAddress(row.worker), 6, 4)}</span>
                    </td>
                    <td>
                      <Chip tone={row.invoiceStatus === "Paid" ? "warn" : "neutral"}>
                        {row.invoiceStatus}
                      </Chip>
                    </td>
                    <td className="num">
                      <Mono>{formatUnits(row.vaultSpent)} XLM</Mono>
                    </td>
                    <td>
                      <Chip tone={row.decision.allowed ? "ok" : "bad"}>
                        {row.decision.allowed
                          ? "Allowed"
                          : `${row.decision.code} (${row.decision.numeric})`}
                      </Chip>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="note">
            Worker A's debit is applied once. Worker B reaches the same invoice identity and is
            refused at the already-paid check, so the vault is debited once for one invoice no
            matter which worker wins the race.
          </p>
        </div>
      ) : null}

      <div className="order">
        <span className="order__label">Contract check order</span>
        <ol className="order__list">
          {CHECK_ORDER.map((check) => {
            const fired = decision !== null && !decision.allowed && decision.code === check;
            return (
              <li key={check} className={`order__item${fired ? " order__item--fired" : ""}`}>
                <Mono>{check}</Mono>
              </li>
            );
          })}
        </ol>
      </div>
    </Panel>
  );
}
