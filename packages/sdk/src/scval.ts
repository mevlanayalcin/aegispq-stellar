/**
 * Encoding of the contract's `#[contracttype]` values.
 *
 * Soroban encodes a data-carrying enum variant as
 * `ScVal::Vec([ScVal::Symbol(variant), payload])`; a unit-only enum as
 * `ScVal::U32(discriminant)`; a mixed enum's unit variant as
 * `ScVal::Vec([ScVal::Symbol(variant)])`. A struct is an
 * `ScVal::Map` with symbol keys.
 *
 * These shapes were checked against the Rust contract with the
 * `test_snapshots` XDR output; see `packages/sdk/test/scval.test.ts`.
 */

import { xdr } from "@stellar/stellar-sdk";
import {
  MlDsaSizes,
  type MlDsaLevel,
  VaultError,
  vaultErrorName,
} from "./constants.js";

const { ScVal } = xdr;

export type ClassicalKeyKind = "Ed25519" | "Secp256r1";
export type ClassicalSignatureKind = "None" | "Ed25519" | "Secp256r1";

function variant(name: string, payload?: xdr.ScVal): xdr.ScVal {
  const values: xdr.ScVal[] = [ScVal.scvSymbol(name)];
  if (payload !== undefined) values.push(payload);
  // stellar-sdk types `scvVec` against the concrete element union; every
  // element here is an ScVal subclass.
  return ScVal.scvVec(values as never);
}

function bytes(value: Uint8Array): xdr.ScVal {
  return ScVal.scvBytes(value);
}

export function mlDsaPublicKey(
  level: MlDsaLevel,
  publicKey: Uint8Array,
): xdr.ScVal {
  if (publicKey.length !== MlDsaSizes[level].publicKey) {
    throw new Error(
      `${level} public key must be ${MlDsaSizes[level].publicKey} bytes, got ${publicKey.length}`,
    );
  }
  return variant(level, bytes(publicKey));
}

export function mlDsaSignature(
  level: MlDsaLevel,
  signature: Uint8Array,
): xdr.ScVal {
  if (signature.length !== MlDsaSizes[level].signature) {
    throw new Error(
      `${level} signature must be ${MlDsaSizes[level].signature} bytes, got ${signature.length}`,
    );
  }
  return variant(level, bytes(signature));
}

export function classicalKey(
  kind: ClassicalKeyKind,
  key: Uint8Array,
): xdr.ScVal {
  const expected = kind === "Ed25519" ? 32 : 65;
  if (key.length !== expected) {
    throw new Error(`${kind} key must be ${expected} bytes, got ${key.length}`);
  }
  return variant(kind, bytes(key));
}

export function classicalSignature(
  kind: ClassicalSignatureKind,
  signature?: Uint8Array,
): xdr.ScVal {
  if (kind === "None") return variant("None");
  if (!signature) throw new Error(`${kind} signature bytes are required`);
  if (signature.length !== 64) {
    throw new Error(`${kind} signature must be 64 bytes, got ${signature.length}`);
  }
  return variant(kind, bytes(signature));
}

/** The vault's `VaultAuthProof` struct, with its map keys in sorted order. */
export function vaultAuthProof(params: {
  level: MlDsaLevel;
  mlDsaSignature: Uint8Array;
  classicalKind: ClassicalSignatureKind;
  classicalSignature?: Uint8Array;
}): xdr.ScVal {
  return ScVal.scvMap([
    new xdr.ScMapEntry({
      key: ScVal.scvSymbol("classical"),
      val: classicalSignature(params.classicalKind, params.classicalSignature),
    }),
    new xdr.ScMapEntry({
      key: ScVal.scvSymbol("ml_dsa"),
      val: mlDsaSignature(params.level, params.mlDsaSignature),
    }),
  ]);
}

/** Fleet `RootProof`, carrying both factors plus monotonic nonce and expiry ledger. */
export function rootProof(params: {
  level: MlDsaLevel;
  mlDsaSignature: Uint8Array;
  classicalKind: ClassicalSignatureKind;
  classicalSignature?: Uint8Array;
  nonce: bigint;
  expiryLedger: number;
}): xdr.ScVal {
  return ScVal.scvMap([
    new xdr.ScMapEntry({
      key: ScVal.scvSymbol("classical"),
      val: classicalSignature(params.classicalKind, params.classicalSignature),
    }),
    new xdr.ScMapEntry({
      key: ScVal.scvSymbol("expiry_ledger"),
      val: xdr.ScVal.scvU32(params.expiryLedger),
    }),
    new xdr.ScMapEntry({
      key: ScVal.scvSymbol("ml_dsa"),
      val: mlDsaSignature(params.level, params.mlDsaSignature),
    }),
    new xdr.ScMapEntry({
      key: ScVal.scvSymbol("nonce"),
      val: xdr.ScVal.scvU64(xdr.Uint64.fromString(params.nonce.toString())),
    }),
  ]);
}

/** Read the symbolic variant name of an encoded enum. */
export function enumVariant(value: xdr.ScVal): string | undefined {
  const vec = (value as xdr.ScValVec).value;
  if (!Array.isArray(vec) || vec.length === 0) return undefined;
  const first = vec[0] as xdr.ScValSymbol | undefined;
  return first?.value;
}

/** Decode a contract-level error number into a readable name. */
export function describeContractError(code: number): string {
  const name = vaultErrorName(code);
  if (name) return `${name} (${code})`;
  return `unknown contract error (${code})`;
}

export { VaultError };

/** Minimal structural reader for `scValToNative`-style values. */
export function asBigInt(value: unknown): bigint {
  if (typeof value === "bigint") return value;
  if (typeof value === "number" && Number.isInteger(value)) return BigInt(value);
  if (typeof value === "string" && /^-?\d+$/.test(value)) return BigInt(value);
  throw new Error(`expected an integer, got ${String(value)}`);
}

export function asString(value: unknown): string {
  if (typeof value === "string") return value;
  if (value instanceof Uint8Array) {
    return new TextDecoder().decode(value);
  }
  throw new Error(`expected a string, got ${String(value)}`);
}

export function asBoolean(value: unknown): boolean {
  if (typeof value === "boolean") return value;
  throw new Error(`expected a boolean, got ${String(value)}`);
}

export function asBytes(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (value instanceof Buffer) return new Uint8Array(value);
  throw new Error("expected bytes");
}

export function asArray<T>(value: unknown): T[] {
  if (Array.isArray(value)) return value as T[];
  throw new Error("expected an array");
}

export function asRecord(value: unknown): Record<string, unknown> {
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  throw new Error("expected a map");
}
