/**
 * CAP-85 fleet operation messages.
 *
 * A fleet contract verifies an ML-DSA + Ed25519 proof over a byte string, not
 * over a Soroban authorization payload. These builders are the single place
 * that layout is defined, so a CLI proof and a test proof cannot drift.
 */

import { xdr } from "@stellar/stellar-sdk";
import { FleetOp, type FleetOpName } from "./constants.js";
import { fleetMessage, u32Bytes, u64Bytes } from "./domain.js";
import { concat, sha256, te } from "./crypto.js";

export function registerExecutableMessage(
  tag: string,
  wasmHash: Uint8Array,
  nonce: bigint,
  expiryLedger: number,
): Uint8Array {
  if (wasmHash.length !== 32) throw new Error("wasm hash must be 32 bytes");
  return fleetMessage(FleetOp.register, [te(tag), wasmHash], nonce, expiryLedger);
}

export function extendExecutableRefMessage(
  tag: string,
  threshold: number,
  extendTo: number,
  nonce: bigint,
  expiryLedger: number,
): Uint8Array {
  return fleetMessage(
    FleetOp.extend,
    [te(tag), u32Bytes(threshold), u32Bytes(extendTo)],
    nonce,
    expiryLedger,
  );
}

export function proposeUpgradeMessage(
  tag: string,
  wasmHash: Uint8Array,
  nonce: bigint,
  expiryLedger: number,
): Uint8Array {
  if (wasmHash.length !== 32) throw new Error("wasm hash must be 32 bytes");
  return fleetMessage(FleetOp.propose, [te(tag), wasmHash], nonce, expiryLedger);
}

export function executeUpgradeMessage(
  tag: string,
  wasmHash: Uint8Array,
  proposedAt: bigint,
  nonce: bigint,
  expiryLedger: number,
): Uint8Array {
  if (wasmHash.length !== 32) throw new Error("wasm hash must be 32 bytes");
  return fleetMessage(
    FleetOp.execute,
    [te(tag), wasmHash, u64Bytes(proposedAt)],
    nonce,
    expiryLedger,
  );
}

export function deployVaultMessage(
  salt: Uint8Array,
  constructorArgsVec: xdr.ScVal,
  nonce: bigint,
  expiryLedger: number,
): Uint8Array {
  if (salt.length !== 32) throw new Error("salt must be 32 bytes");
  const argsHash = sha256(new Uint8Array(constructorArgsVec.toXDR()));
  return fleetMessage(FleetOp.deploy, [salt, argsHash], nonce, expiryLedger);
}

/** Generic form used by the CLI. */
export function fleetOperationMessage(
  op: FleetOpName,
  fields: Uint8Array[],
  nonce: bigint,
  expiryLedger: number,
): Uint8Array {
  return fleetMessage(FleetOp[op], fields, nonce, expiryLedger);
}

export { concat };
