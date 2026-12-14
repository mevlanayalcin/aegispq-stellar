/**
 * Soroban transaction construction.
 *
 * No network calls live here: the caller simulates and submits with the SDK's
 * RPC client. Keeping construction pure is what lets the repository test the
 * exact XDR an owner or a worker produces without a funded account.
 */

import {
  Account,
  Address,
  Keypair,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  buildAuthorizationEntryPreimage,
  hash,
  nativeToScVal,
  xdr,
} from "@stellar/stellar-sdk";
import { authMessage as authMessageRaw, domainContext, networkId } from "./domain.js";
import { sign as mlDsaSign } from "./crypto.js";
import { rootProof, vaultAuthProof } from "./scval.js";
import type { MlDsaLevel } from "./constants.js";

const { ScVal, Int64 } = xdr;

export interface ContractCall {
  vault: string;
  fn: string;
  args: xdr.ScVal[];
}

export function addressArg(value: string): xdr.ScVal {
  return new Address(value).toScVal();
}

export function u64Arg(value: bigint): xdr.ScVal {
  return nativeToScVal(value, { type: "u64" });
}

export function i128Arg(value: bigint): xdr.ScVal {
  return nativeToScVal(value, { type: "i128" });
}

export function u32Arg(value: number): xdr.ScVal {
  return nativeToScVal(value, { type: "u32" });
}

export function stringArg(value: string): xdr.ScVal {
  return nativeToScVal(value, { type: "string" });
}

export function vecArg(values: xdr.ScVal[]): xdr.ScVal {
  return ScVal.scvVec(values);
}

export function invokeContractArgs(call: ContractCall): xdr.InvokeContractArgs {
  return new xdr.InvokeContractArgs({
    contractAddress: new Address(call.vault).toScAddress(),
    functionName: call.fn,
    args: call.args,
  });
}

export function invocationFor(call: ContractCall): xdr.SorobanAuthorizedInvocation {
  return new xdr.SorobanAuthorizedInvocation({
    function:
      xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        invokeContractArgs(call),
      ),
    subInvocations: [],
  });
}

export function invokeOperation(
  call: ContractCall,
  auth: xdr.SorobanAuthorizationEntry[] = [],
): xdr.Operation {
  return Operation.invokeHostFunction({
    func: xdr.HostFunction.hostFunctionTypeInvokeContract(invokeContractArgs(call)),
    auth,
  });
}

export function buildTransaction(params: {
  source: string;
  sequence: string;
  networkPassphrase: string;
  operations: xdr.Operation[];
  fee?: string;
  timeout?: number;
}): ReturnType<TransactionBuilder["build"]> {
  const builder = new TransactionBuilder(
    new Account(params.source, params.sequence),
    {
      fee: params.fee ?? "1000000",
      networkPassphrase: params.networkPassphrase,
    },
  );
  for (const operation of params.operations) builder.addOperation(operation);
  return builder.setTimeout(params.timeout ?? 60).build();
}

/** `settle_invoice(worker, merchant, invoice_id, amount)`. */
export function settleCall(params: {
  vault: string;
  worker: string;
  /** `W...` muxed contract destination; the id must equal `invoiceId`. */
  merchant: string;
  invoiceId: bigint;
  amount: bigint;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "settle_invoice",
    args: [
      addressArg(params.worker),
      addressArg(params.merchant),
      u64Arg(params.invoiceId),
      i128Arg(params.amount),
    ],
  };
}

/** `approve_invoice(merchant, invoice_id, token, amount, deadline, agents)`. */
export function approveCall(params: {
  vault: string;
  merchant: string;
  invoiceId: bigint;
  token: string;
  amount: bigint;
  deadline: bigint;
  agents: string[];
}): ContractCall {
  return {
    vault: params.vault,
    fn: "approve_invoice",
    args: [
      addressArg(params.merchant),
      u64Arg(params.invoiceId),
      addressArg(params.token),
      i128Arg(params.amount),
      u64Arg(params.deadline),
      vecArg(params.agents.map(addressArg)),
    ],
  };
}

export function readCall(params: {
  vault: string;
  fn: string;
  args?: xdr.ScVal[];
}): ContractCall {
  return {
    vault: params.vault,
    fn: params.fn,
    args: params.args ?? [],
  };
}

/**
 * A random nonce for an authorization entry. The nonce is part of the signed
 * payload; it is not an invoice identity and never resets paid state.
 *
 * Soroban's `nonce` is a signed 64 bit integer, so the draw is masked to the
 * positive half of the range. A full u64 draw would overflow `Int64` and fail
 * before the transaction is even built.
 */
export function randomNonce(): bigint {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  return new DataView(bytes.buffer).getBigUint64(0, false) & 0x7fff_ffff_ffff_ffffn;
}

/**
 * Root credentials for this vault: `AddressWithDelegates` with an empty
 * delegate list. The empty list is what the contract's `__check_auth` sees as
 * "root action"; attaching any delegate makes the same proof fail.
 */
export function rootCredentials(params: {
  vault: string;
  nonce: bigint;
  expirationLedger: number;
}): xdr.SorobanCredentials {
  const addressCredentials = new xdr.SorobanAddressCredentials({
    address: new Address(params.vault).toScAddress(),
    nonce: Int64.fromString(params.nonce.toString()),
    signatureExpirationLedger: params.expirationLedger,
    signature: ScVal.scvVec([]),
  });
  return xdr.SorobanCredentials.sorobanCredentialsAddressWithDelegates(
    new xdr.SorobanAddressCredentialsWithDelegates({
      addressCredentials,
      delegates: [],
    }),
  );
}

/**
 * Build, domain-separate and sign a root authorization entry.
 *
 * The callback `authorizeEntry` installs receives the host's 32-byte
 * `signature_payload`; the ML-DSA signature covers
 * `"AegisPQ:auth:v1" || level || payload` under the vault's FIPS 204 context,
 * and the Ed25519 co-signature covers the same bytes. Both factors are always
 * present: `strict AND-mode` has no OR branch.
 */
export async function signRootAuthorization(params: {
  call: ContractCall;
  level: MlDsaLevel;
  mlDsaSecretKey: Uint8Array;
  ed25519SecretKey: Uint8Array;
  networkPassphrase: string;
  expirationLedger: number;
  nonce?: bigint;
}): Promise<xdr.SorobanAuthorizationEntry> {
  const entry = new xdr.SorobanAuthorizationEntry({
    credentials: rootCredentials({
      vault: params.call.vault,
      nonce: params.nonce ?? randomNonce(),
      expirationLedger: params.expirationLedger,
    }),
    rootInvocation: invocationFor(params.call),
  });

  const context = domainContext({
    networkId: networkId(params.networkPassphrase),
    contractAddress: params.call.vault,
  });
  const keypair = Keypair.fromRawEd25519Seed(
    Buffer.from(params.ed25519SecretKey),
  );

  return authorizeEntry(
    entry,
    async (_preimage, payload) => {
      // `authorizeEntry` passes the host's signature payload. The extra hash is
      // the same one the contract takes as `signature_payload`.
      const payloadBytes = new Uint8Array(payload);
      const message = authMessageFor(params.level, payloadBytes);
      const mlSignature = mlDsaSign(
        params.level,
        message,
        params.mlDsaSecretKey,
        context,
      );
      const classicalSignature = new Uint8Array(keypair.sign(Buffer.from(message)));
      return {
        signatureScVal: vaultAuthProof({
          level: params.level,
          mlDsaSignature: mlSignature,
          classicalKind: "Ed25519",
          classicalSignature,
        }),
        address: params.call.vault,
      };
    },
    params.expirationLedger,
    params.networkPassphrase,
    params.call.vault,
  );
}

/**
 * Fleet operations are authorized by a `RootProof` argument, not a Soroban
 * authorization entry. The proof signs the operation message directly.
 */
export function signFleetProof(params: {
  level: MlDsaLevel;
  mlDsaSecretKey: Uint8Array;
  ed25519SecretKey: Uint8Array;
  contractAddress: string;
  networkPassphrase: string;
  message: Uint8Array;
  nonce: bigint;
  expiryLedger: number;
}): xdr.ScVal {
  const context = domainContext({
    networkId: networkId(params.networkPassphrase),
    contractAddress: params.contractAddress,
  });
  const mlSignature = mlDsaSign(
    params.level,
    params.message,
    params.mlDsaSecretKey,
    context,
  );
  const keypair = Keypair.fromRawEd25519Seed(
    Buffer.from(params.ed25519SecretKey),
  );
  const classicalSignature = new Uint8Array(
    keypair.sign(Buffer.from(params.message)),
  );
  return rootProof({
    level: params.level,
    mlDsaSignature: mlSignature,
    classicalKind: "Ed25519",
    classicalSignature,
    nonce: params.nonce,
    expiryLedger: params.expiryLedger,
  });
}

/** Hash an authorization preimage the way `authorizeEntry` does. */
export function authorizationPayload(
  entry: xdr.SorobanAuthorizationEntry,
  networkPassphrase: string,
  validUntilLedger: number,
): Uint8Array {
  const preimage = buildAuthorizationEntryPreimage(
    entry,
    validUntilLedger,
    networkPassphrase,
  );
  return new Uint8Array(hash(preimage.toXDR()));
}

// `authMessage` lives in domain.ts; re-exported as a tiny wrapper so this
// module's signing helpers stay readable.
function authMessageFor(level: MlDsaLevel, payload: Uint8Array): Uint8Array {
  return authMessageRaw(level, payload);
}

/** `register_session(delegate, per_tx_cap, epoch_limit, tokens, destinations, expiry_ledger)`. */
export function registerSessionCall(params: {
  vault: string;
  delegate: string;
  perTxCap: bigint;
  epochLimit: bigint;
  allowedTokens: string[];
  allowedDestinations: string[];
  expiryLedger: number;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "register_session",
    args: [
      addressArg(params.delegate),
      i128Arg(params.perTxCap),
      i128Arg(params.epochLimit),
      vecArg(params.allowedTokens.map(addressArg)),
      vecArg(params.allowedDestinations.map(addressArg)),
      u32Arg(params.expiryLedger),
    ],
  };
}

/** `freeze_session(delegate, frozen)`. */
export function freezeSessionCall(params: {
  vault: string;
  delegate: string;
  frozen: boolean;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "freeze_session",
    args: [addressArg(params.delegate), nativeToScVal(params.frozen, { type: "bool" })],
  };
}

/** `revoke_session(delegate)`. */
export function revokeSessionCall(params: {
  vault: string;
  delegate: string;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "revoke_session",
    args: [addressArg(params.delegate)],
  };
}

/** `revoke_invoice(merchant, invoice_id)`. */
export function revokeInvoiceCall(params: {
  vault: string;
  merchant: string;
  invoiceId: bigint;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "revoke_invoice",
    args: [addressArg(params.merchant), u64Arg(params.invoiceId)],
  };
}

/** `deposit_muxed(from, to, token, amount)`. */
export function depositMuxedCall(params: {
  vault: string;
  from: string;
  to: string;
  token: string;
  amount: bigint;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "deposit_muxed",
    args: [
      addressArg(params.from),
      addressArg(params.to),
      addressArg(params.token),
      i128Arg(params.amount),
    ],
  };
}

/** `get_invoice(merchant, invoice_id)`. */
export function getInvoiceCall(params: {
  vault: string;
  merchant: string;
  invoiceId: bigint;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "get_invoice",
    args: [addressArg(params.merchant), u64Arg(params.invoiceId)],
  };
}

/** `get_session(delegate)`. */
export function getSessionCall(params: {
  vault: string;
  delegate: string;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "get_session",
    args: [addressArg(params.delegate)],
  };
}

/** `is_paid(merchant, invoice_id)`. */
export function isPaidCall(params: {
  vault: string;
  merchant: string;
  invoiceId: bigint;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "is_paid",
    args: [addressArg(params.merchant), u64Arg(params.invoiceId)],
  };
}

/** `muxed_balance(address, id)`. */
export function muxedBalanceCall(params: {
  vault: string;
  address: string;
  id: bigint;
}): ContractCall {
  return {
    vault: params.vault,
    fn: "muxed_balance",
    args: [addressArg(params.address), u64Arg(params.id)],
  };
}

/** `get_receipt(payer_vault, invoice_id)` on the merchant contract. */
export function merchantReceiptCall(params: {
  merchant: string;
  vault: string;
  invoiceId: bigint;
}): ContractCall {
  return {
    vault: params.merchant,
    fn: "get_receipt",
    args: [addressArg(params.vault), u64Arg(params.invoiceId)],
  };
}

/** `balance(token)` on the merchant contract. */
export function merchantBalanceCall(params: {
  merchant: string;
  token: string;
}): ContractCall {
  return {
    vault: params.merchant,
    fn: "balance",
    args: [addressArg(params.token)],
  };
}

/**
 * Credentials for a plain Stellar account (`G...`) authorization entry.
 *
 * A worker is an ordinary account, not a custom account: the host verifies its
 * Ed25519 signature natively. The legacy `Address` credential is the shape the
 * host expects for that case.
 */
export function accountCredentials(params: {
  address: string;
  nonce: bigint;
  expirationLedger: number;
}): xdr.SorobanCredentials {
  return xdr.SorobanCredentials.sorobanCredentialsAddress(
    new xdr.SorobanAddressCredentials({
      address: new Address(params.address).toScAddress(),
      nonce: Int64.fromString(params.nonce.toString()),
      signatureExpirationLedger: params.expirationLedger,
      signature: ScVal.scvVec([]),
    }),
  );
}

/**
 * Sign an authorization entry as a plain account (a worker).
 *
 * `authorizeEntry` computes the host payload, signs it with the keypair and
 * installs the standard `{ public_key, signature }` map the host verifies.
 */
export async function signAccountAuthorization(params: {
  call: ContractCall;
  keypair: Keypair;
  networkPassphrase: string;
  expirationLedger: number;
  nonce?: bigint;
}): Promise<xdr.SorobanAuthorizationEntry> {
  const entry = new xdr.SorobanAuthorizationEntry({
    credentials: accountCredentials({
      address: params.keypair.publicKey(),
      nonce: params.nonce ?? randomNonce(),
      expirationLedger: params.expirationLedger,
    }),
    rootInvocation: invocationFor(params.call),
  });
  return authorizeEntry(
    entry,
    params.keypair,
    params.expirationLedger,
    params.networkPassphrase,
  );
}
