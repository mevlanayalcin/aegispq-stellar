import { describe, expect, it } from "vitest";
import { xdr } from "@stellar/stellar-sdk";
import {
  classicalKey,
  classicalSignature,
  enumVariant,
  mlDsaPublicKey,
  mlDsaSignature,
  vaultAuthProof,
} from "../src/index.js";

function hex(value: xdr.ScVal): string {
  return Buffer.from(value.toXDR()).toString("hex");
}

describe("contracttype encoding", () => {
  it("encodes a pure unit enum as ScVal::U32", () => {
    // Matches the Rust fixture for `MlDsaLevel::Dsa65`.
    expect(hex(xdr.ScVal.scvU32(1))).toBe("0000000300000001");
  });

  it("encodes a data enum as [Symbol(variant), payload]", () => {
    const value = mlDsaSignature("Dsa44", new Uint8Array(2420).fill(3));
    expect(hex(value).startsWith("0000001000000001000000020000000f000000054473613434")).toBe(
      true,
    );
    expect(enumVariant(value)).toBe("Dsa44");
  });

  it("encodes a unit variant of a mixed enum as a one element vec", () => {
    const value = classicalSignature("None");
    expect(enumVariant(value)).toBe("None");
    expect(value instanceof xdr.ScValVec).toBe(true);
    expect((value as xdr.ScValVec).value?.length).toBe(1);
  });

  it("refuses key and signature material of the wrong length", () => {
    expect(() => mlDsaPublicKey("Dsa65", new Uint8Array(32))).toThrow(/1952/);
    expect(() => mlDsaSignature("Dsa87", new Uint8Array(3309))).toThrow(/4627/);
    expect(() => classicalKey("Ed25519", new Uint8Array(65))).toThrow(/32/);
    expect(() => classicalSignature("Ed25519", new Uint8Array(63))).toThrow(
      /64/,
    );
  });

  it("emits a struct map with sorted keys", () => {
    const proof = vaultAuthProof({
      level: "Dsa44",
      mlDsaSignature: new Uint8Array(2420).fill(5),
      classicalKind: "Ed25519",
      classicalSignature: new Uint8Array(64).fill(4),
    });
    const entries = (proof as xdr.ScValMap).value ?? [];
    const keys = entries.map((entry) => (entry.key as xdr.ScValSymbol).value);
    expect(keys).toEqual(["classical", "ml_dsa"]);
  });
});
