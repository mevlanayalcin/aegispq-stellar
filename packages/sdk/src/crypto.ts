/**
 * Small byte helpers and the ML-DSA primitives.
 *
 * The SDK never derives a key from user input implicitly: `keygen` takes an
 * optional 32-byte seed only for reproducible tests and demo fixtures.
 */

import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { MlDsaSizes, type MlDsaLevel } from "./constants.js";

const IMPLEMENTATIONS = {
  Dsa44: ml_dsa44,
  Dsa65: ml_dsa65,
  Dsa87: ml_dsa87,
} as const;

export function te(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error("hex string has an odd length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    const byte = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) throw new Error(`invalid hex at byte ${i}`);
    out[i] = byte;
  }
  return out;
}

export function sha256(data: Uint8Array): Uint8Array {
  return nobleSha256(data);
}

export interface MlDsaKeypair {
  level: MlDsaLevel;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

/**
 * Generate an ML-DSA keypair.
 *
 * `seed` must be 32 bytes when provided. It exists so tests and the browser
 * demo can show a reproducible key without weakening production keygen.
 */
export function keygen(level: MlDsaLevel, seed?: Uint8Array): MlDsaKeypair {
  if (seed !== undefined && seed.length !== 32) {
    throw new Error(`ML-DSA seed must be 32 bytes, got ${seed.length}`);
  }
  const implementation = IMPLEMENTATIONS[level];
  const pair = implementation.keygen(seed);
  const sizes = MlDsaSizes[level];
  if (pair.publicKey.length !== sizes.publicKey) {
    throw new Error(`${level} public key has the wrong length`);
  }
  if (pair.secretKey.length !== sizes.secretKey) {
    throw new Error(`${level} secret key has the wrong length`);
  }
  return {
    level,
    publicKey: pair.publicKey,
    secretKey: pair.secretKey,
  };
}

/**
 * FIPS 204 signature. The context is a positional part of the signature, not an
 * option with a default: an empty context would verify on a differently
 * separated deployment.
 */
export function sign(
  level: MlDsaLevel,
  message: Uint8Array,
  secretKey: Uint8Array,
  context: Uint8Array,
): Uint8Array {
  return IMPLEMENTATIONS[level].sign(message, secretKey, { context });
}

export function verify(
  level: MlDsaLevel,
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
  context: Uint8Array,
): boolean {
  try {
    return IMPLEMENTATIONS[level].verify(signature, message, publicKey, {
      context,
    });
  } catch {
    return false;
  }
}

/** The one byte mixed into the signed message so levels cannot be confused. */
export function levelTag(level: MlDsaLevel): number {
  return MlDsaSizes[level].tag;
}
