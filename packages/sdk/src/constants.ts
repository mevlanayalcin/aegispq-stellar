/**
 * Protocol constants shared by the contracts, the SDK and the demo.
 *
 * These strings are part of the on-chain domain separation. Changing one is a
 * protocol-version change and invalidates every existing signature.
 */

/** Mixed into every FIPS 204 verification context. */
export const PROTOCOL_TAG = "AegisPQ:v1";

/** Prefix of the bytes the vault root key signs. */
export const AUTH_MESSAGE_TAG = "AegisPQ:auth:v1";

/** Prefix of every fleet operation message. */
export const FLEET_MESSAGE_PREFIX = "AegisPQ:fleet:v1:";

/** Fleet operation discriminants. Each is part of the signed message. */
export const FleetOp = {
  register: 1,
  extend: 2,
  propose: 3,
  execute: 4,
  deploy: 5,
} as const;

export type FleetOpName = keyof typeof FleetOp;

/** Fixed 24-hour epoch window: one day, in whole seconds. */
export const EPOCH_WINDOW_SECS = 86_400n;

/** One Stellar lumen in stroops. */
export const STROOP_PER_XLM = 10_000_000n;

/** ML-DSA parameter set names, matching the contract's `MlDsaLevel`. */
export const MlDsaLevels = ["Dsa44", "Dsa65", "Dsa87"] as const;
export type MlDsaLevel = (typeof MlDsaLevels)[number];

/** Disk / wire sizes of each parameter set. */
export const MlDsaSizes: Record<
  MlDsaLevel,
  { publicKey: number; secretKey: number; signature: number; tag: number }
> = {
  Dsa44: { publicKey: 1312, secretKey: 2560, signature: 2420, tag: 0x44 },
  Dsa65: { publicKey: 1952, secretKey: 4032, signature: 3309, tag: 0x65 },
  Dsa87: { publicKey: 2592, secretKey: 4896, signature: 4627, tag: 0x87 },
};

/**
 * Contract `Error` discriminants. The numeric values match `error.rs`; the SDK
 * uses the names so a dry run and a ledger failure read the same.
 */
export const VaultError = {
  RootNotConfigured: 1,
  LevelMismatch: 2,
  ClassicalSignatureRequired: 3,
  ClassicalNotConfigured: 4,
  ClassicalVerifierMismatch: 5,
  DelegatesNotAllowedOnRootAction: 6,
  DelegateSetInvalid: 7,
  DelegateContextCountInvalid: 8,
  DelegateAdminEscalationBlocked: 9,
  UnsupportedAuthContext: 10,
  CreateContractContextNotAllowed: 11,
  UnknownAdminFunction: 12,
  SessionNotFound: 13,
  SessionRevoked: 14,
  SessionFrozen: 15,
  SessionExpired: 16,
  PerTxCapExceeded: 17,
  EpochLimitExceeded: 18,
  TokenNotAllowed: 19,
  DestinationNotAllowed: 20,
  InvoiceNotFound: 21,
  AlreadyPaid: 22,
  InvoiceRevoked: 23,
  InvoiceExpired: 24,
  AmountMismatch: 25,
  WrongAsset: 26,
  NonPositiveAmount: 27,
  MuxedIdMismatch: 28,
  MuxedIdRequired: 29,
  AgentNotAuthorizedForInvoice: 30,
  BudgetExceeded: 31,
  ArithmeticOverflow: 32,
  MalformedTransferContext: 33,
  NotVaultSender: 34,
  NotATransfer: 35,
  HighValueRequiresRoot: 36,
  InvalidBudget: 37,
  DeadlineInPast: 38,
  NotAMuxedContractStrkey: 39,
  MuxedDestinationNotThisVault: 40,
  InvalidSessionTerms: 41,
  ExecutableAlreadyPinned: 42,
  MlDsaVerifierMismatch: 43,
} as const;

export type VaultErrorName = keyof typeof VaultError;

/** Reverse lookup used when a host reports a numeric contract error. */
export function vaultErrorName(code: number): VaultErrorName | undefined {
  return (Object.keys(VaultError) as VaultErrorName[]).find(
    (name) => VaultError[name] === code,
  );
}
