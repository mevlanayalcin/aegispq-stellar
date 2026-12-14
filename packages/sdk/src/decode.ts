/**
 * Decoding of the vault's and merchant's return values into the same TypeScript
 * shapes the policy module consumes.
 */

import { scValToNative, xdr } from "@stellar/stellar-sdk";
import {
  asArray,
  asBigInt,
  asBoolean,
  asRecord,
  asString,
} from "./scval.js";
import type { Invoice, InvoiceStatus, Session } from "./policy.js";

const STATUS: InvoiceStatus[] = ["Approved", "Paid", "Revoked"];

export interface VaultState {
  token: string;
  budget: bigint;
  spent: bigint;
  highValueThreshold: bigint;
  rootLevel: number;
  ledgerSequence: number;
  ledgerTimestamp: bigint;
}

export interface SettlementResult {
  merchant: string;
  invoiceId: bigint;
  token: string;
  amount: bigint;
  paidAt: bigint;
  spentAfter: bigint;
  budget: bigint;
  /** `W...` destination, so an operator can match the SAC event. */
  destination: string;
}

export interface MerchantReceipt {
  invoiceId: bigint;
  token: string;
  amount: bigint;
  firstSeenAt: bigint;
}

export interface SessionView {
  session: Session;
  windowRemaining: bigint;
  isActive: boolean;
}

function native(value: xdr.ScVal): unknown {
  return scValToNative(value);
}

export function decodeInvoice(scval: xdr.ScVal): Invoice {
  const raw = asRecord(native(scval));
  const statusIndex = Number(raw.status ?? 0);
  const status = STATUS[statusIndex];
  if (!status) throw new Error(`unknown invoice status ${statusIndex}`);
  return {
    merchant: asString(raw.merchant),
    invoiceId: asBigInt(raw.invoice_id),
    token: asString(raw.token),
    amount: asBigInt(raw.amount),
    deadline: asBigInt(raw.deadline),
    agents: asArray<unknown>(raw.agents).map(asString),
    status,
    paidAt: asBigInt(raw.paid_at),
  };
}

export function decodeSession(rawValue: unknown): Session {
  const raw = asRecord(rawValue);
  return {
    delegate: asString(raw.delegate),
    perTxCap: asBigInt(raw.per_tx_cap),
    epochLimit: asBigInt(raw.epoch_limit),
    windowStart: asBigInt(raw.window_start),
    windowSpent: asBigInt(raw.window_spent),
    allowedTokens: asArray<unknown>(raw.allowed_tokens).map(asString),
    allowedDestinations: asArray<unknown>(raw.allowed_destinations).map(asString),
    expiryLedger: Number(asBigInt(raw.expiry_ledger)),
    frozen: asBoolean(raw.frozen),
    revoked: asBoolean(raw.revoked),
  };
}

export function decodeSessionView(scval: xdr.ScVal): SessionView {
  const raw = asRecord(native(scval));
  return {
    session: decodeSession(raw.session),
    windowRemaining: asBigInt(raw.window_remaining),
    isActive: asBoolean(raw.is_active),
  };
}

export function decodeVaultState(scval: xdr.ScVal): VaultState {
  const raw = asRecord(native(scval));
  return {
    token: asString(raw.token),
    budget: asBigInt(raw.budget),
    spent: asBigInt(raw.spent),
    highValueThreshold: asBigInt(raw.high_value_threshold),
    rootLevel: Number(asBigInt(raw.root_level)),
    ledgerSequence: Number(asBigInt(raw.ledger_sequence)),
    ledgerTimestamp: asBigInt(raw.ledger_timestamp),
  };
}

export function decodeSettlement(scval: xdr.ScVal): SettlementResult {
  const raw = asRecord(native(scval));
  return {
    merchant: asString(raw.merchant),
    invoiceId: asBigInt(raw.invoice_id),
    token: asString(raw.token),
    amount: asBigInt(raw.amount),
    paidAt: asBigInt(raw.paid_at),
    spentAfter: asBigInt(raw.spent_after),
    budget: asBigInt(raw.budget),
    destination: asString(raw.destination),
  };
}

export function decodeReceipt(scval: xdr.ScVal): MerchantReceipt {
  const raw = asRecord(native(scval));
  return {
    invoiceId: asBigInt(raw.invoice_id),
    token: asString(raw.token),
    amount: asBigInt(raw.amount),
    firstSeenAt: asBigInt(raw.first_seen_at),
  };
}
