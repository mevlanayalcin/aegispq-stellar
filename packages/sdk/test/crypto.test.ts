import { describe, expect, it } from "vitest";
import {
  MlDsaLevels,
  MlDsaSizes,
  authMessage,
  domainContext,
  fromHex,
  keygen,
  levelTag,
  networkId,
  sign,
  toHex,
  verify,
} from "../src/index.js";
import { Networks } from "@stellar/stellar-sdk";

const CONTEXT = new Uint8Array(32).fill(9);
const MESSAGE = new TextEncoder().encode("two workers, one debit");

describe("ML-DSA primitives", () => {
  for (const level of MlDsaLevels) {
    it(`round trips a ${level} key and signature`, () => {
      const pair = keygen(level, new Uint8Array(32).fill(7));
      expect(pair.publicKey.length).toBe(MlDsaSizes[level].publicKey);
      expect(pair.secretKey.length).toBe(MlDsaSizes[level].secretKey);

      const signature = sign(level, MESSAGE, pair.secretKey, CONTEXT);
      expect(signature.length).toBe(MlDsaSizes[level].signature);
      expect(verify(level, signature, MESSAGE, pair.publicKey, CONTEXT)).toBe(
        true,
      );
    });
  }

  it("rejects a signature verified under another context", () => {
    const level = "Dsa65";
    const pair = keygen(level, new Uint8Array(32).fill(7));
    const signature = sign(level, MESSAGE, pair.secretKey, CONTEXT);
    const other = new Uint8Array(32).fill(8);
    expect(verify(level, signature, MESSAGE, pair.publicKey, other)).toBe(false);
  });

  it("rejects a tampered signature", () => {
    const level = "Dsa65";
    const pair = keygen(level, new Uint8Array(32).fill(7));
    const signature = sign(level, MESSAGE, pair.secretKey, CONTEXT);
    signature[100] = signature[100]! ^ 0xff;
    expect(verify(level, signature, MESSAGE, pair.publicKey, CONTEXT)).toBe(
      false,
    );
  });

  it("tags each parameter set distinctly", () => {
    expect(levelTag("Dsa44")).toBe(0x44);
    expect(levelTag("Dsa65")).toBe(0x65);
    expect(levelTag("Dsa87")).toBe(0x87);
  });
});

describe("domain separation vectors", () => {
  // Produced by the Rust contract test `debug_vectors_for_sdk`:
  // network id [2; 32], contract CAAAA...D2KM, protocol tag "AegisPQ:v1".
  it("matches the contract's FIPS 204 context", () => {
    const context = domainContext({
      networkId: new Uint8Array(32).fill(2),
      contractAddress: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
    });
    expect(toHex(context)).toBe(
      "2f5d757b65b995b754271c49488839780deff693d7d9b6ec155f383d42025159",
    );
  });

  it("matches the signed message layout", () => {
    const message = authMessage("Dsa65", new Uint8Array(32).fill(0xab));
    expect(toHex(message)).toBe(
      "416567697350513a617574683a763165abababababababababababababababababababababababababababababababab",
    );
  });

  it("derives the Stellar network id from the passphrase", () => {
    expect(toHex(networkId(Networks.TESTNET))).toBe(
      "cee0302d59844d32bdca915c8203dd44b33fbb7edc19051ea37abedf28ecd472",
    );
  });

  it("refuses a non-contract address", () => {
    expect(() =>
      domainContext({
        networkId: new Uint8Array(32).fill(2),
        contractAddress: "GB7TTOXUFLORTNRRIH5FF665IXTPW2IU5OV5JO2GY7MTLHDP3MD4M4M5",
      }),
    ).toThrow(/contract address/);
  });

  it("rejects a malformed payload length", () => {
    expect(() => authMessage("Dsa65", new Uint8Array(31))).toThrow(/32 bytes/);
    expect(fromHex("00ff").length).toBe(2);
  });
});
