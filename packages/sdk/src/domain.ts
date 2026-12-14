/**
 * Domain separation shared with `contracts/aegis-vault/src/auth.rs`.
 *
 * A signature is bound to:
 *   - the network (Stellar network id = sha256(passphrase)),
 *   - the exact vault contract address,
 *   - this protocol version,
 *   - the ML-DSA level (inside the signed message),
 *   - the host-computed authorization payload (nonce, expiry, invocation tree).
 */

import { Address } from "@stellar/stellar-sdk";
import {
  AUTH_MESSAGE_TAG,
  PROTOCOL_TAG,
  type MlDsaLevel,
} from "./constants.js";
import { concat, levelTag, sha256, te } from "./crypto.js";

/** Stellar network id for a passphrase (mainnet, testnet, futurenet, local). */
export function networkId(passphrase: string): Uint8Array {
  return sha256(te(passphrase));
}

/**
 * FIPS 204 context: `sha256(network_id || contract_address_xdr || "AegisPQ:v1")`.
 *
 * The contract calls `Address::to_xdr(env)`, and `ToXdr` in `soroban-sdk`
 * serializes the value in its **`ScVal`** form, not as a bare `ScAddress`.
 * `Address.toScVal().toXDR()` is that exact encoding; `toScAddress().toXDR()`
 * is one XDR discriminant shorter and would produce a context the contract
 * never hashes. The vector in `test/crypto.test.ts` is pinned by the Rust test
 * `domain_context_vector_matches_sdk`.
 */
export function domainContext(params: {
  networkId: Uint8Array;
  contractAddress: string;
}): Uint8Array {
  if (params.networkId.length !== 32) {
    throw new Error(`network id must be 32 bytes, got ${params.networkId.length}`);
  }
  const address = new Address(params.contractAddress);
  if (address.type !== "contract") {
    throw new Error(
      `domain context needs a contract address, got ${address.type}`,
    );
  }
  const addressXdr = new Uint8Array(address.toScVal().toXDR());
  return sha256(concat(params.networkId, addressXdr, te(PROTOCOL_TAG)));
}

/**
 * The bytes the vault root key signs:
 * `"AegisPQ:auth:v1" || level_tag || signature_payload`.
 *
 * `signature_payload` is the 32-byte hash the host computes for a Soroban
 * authorization entry. Signing the host payload directly would let a signature
 * made for one ML-DSA parameter set verify under another, so the level byte is
 * mandatory.
 */
export function authMessage(
  level: MlDsaLevel,
  signaturePayload: Uint8Array,
): Uint8Array {
  if (signaturePayload.length !== 32) {
    throw new Error(
      `signature payload must be 32 bytes, got ${signaturePayload.length}`,
    );
  }
  return concat(te(AUTH_MESSAGE_TAG), Uint8Array.of(levelTag(level)), signaturePayload);
}

/**
 * Fleet operations are plain messages, not Soroban auth entries:
 * `"AegisPQ:fleet:v1:" || op || <operation specific fields> || nonce(be64) || expiry_ledger(be32)`.
 */
export function fleetMessage(
  op: number,
  fields: Uint8Array[],
  nonce: bigint,
  expiryLedger: number,
): Uint8Array {
  const prefix = new Uint8Array(18);
  prefix.set(te("AegisPQ:fleet:v1:"), 0);
  prefix[17] = op;
  return concat(prefix, ...fields, u64Bytes(nonce), u32Bytes(expiryLedger));
}

export function u64Bytes(value: bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, value, false);
  return out;
}

export function u32Bytes(value: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}
