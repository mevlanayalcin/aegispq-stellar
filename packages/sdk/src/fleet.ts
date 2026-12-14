/**
 * CAP-85 fleet operation messages.
 *
 * A fleet contract verifies an ML-DSA + Ed25519 proof over a byte string, not
 * over a Soroban authorization payload. These builders are the single place
 * that layout is defined, so a CLI proof and a test proof cannot drift.
 */

import { FleetOp, type FleetOpName } from "./constants.js";
import { fleetMessage, u32Bytes, u64Bytes } from "./domain.js";
import { concat, te } from "./crypto.js";

export function registerExecutableMessage(
  tag: string,
  wasmHash: Uint8Array,
): Uint8Array {
  if (wasmHash.length !== 32) throw new Error("wasm hash must be 32 bytes");
  return fleetMessage(FleetOp.register, [te(tag), wasmHash]);
}

export function extendExecutableRefMessage(
  tag: string,
  threshold: number,
  extendTo: number,
): Uint8Array {
  return fleetMessage(FleetOp.extend, [
    te(tag),
    u32Bytes(threshold),
    u32Bytes(extendTo),
  ]);
}

export function proposeUpgradeMessage(
  tag: string,
  wasmHash: Uint8Array,
  proposedAt: bigint,
): Uint8Array {
  if (wasmHash.length !== 32) throw new Error("wasm hash must be 32 bytes");
  return fleetMessage(FleetOp.propose, [
    te(tag),
    wasmHash,
    u64Bytes(proposedAt),
  ]);
}

export function executeUpgradeMessage(
  tag: string,
  wasmHash: Uint8Array,
  proposedAt: bigint,
): Uint8Array {
  if (wasmHash.length !== 32) throw new Error("wasm hash must be 32 bytes");
  return fleetMessage(FleetOp.execute, [
    te(tag),
    wasmHash,
    u64Bytes(proposedAt),
  ]);
}

export function deployVaultMessage(salt: Uint8Array): Uint8Array {
  if (salt.length !== 32) throw new Error("salt must be 32 bytes");
  return fleetMessage(FleetOp.deploy, [salt]);
}

/** Generic form used by the CLI. */
export function fleetOperationMessage(
  op: FleetOpName,
  fields: Uint8Array[],
): Uint8Array {
  return fleetMessage(FleetOp[op], fields);
}

export { concat };
