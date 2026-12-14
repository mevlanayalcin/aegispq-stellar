import { describe, expect, it } from "vitest";
import {
  assertOneDebitPerInvoice,
  decodeMuxedContract,
  encodeMuxedContract,
  muxedAccountKey,
  sameMuxed,
  settlementReceipt,
} from "../src/index.js";

const CONTRACT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

describe("CAP-84 muxed contract addresses", () => {
  it("round trips id 0 and the maximum u64", () => {
    for (const id of [0n, 7n, 2n ** 64n - 1n]) {
      const address = encodeMuxedContract(CONTRACT, id);
      expect(address.startsWith("W")).toBe(true);
      expect(decodeMuxedContract(address)).toEqual({ contract: CONTRACT, id });
    }
  });

  it("keeps None and Some(0) distinct", () => {
    expect(
      sameMuxed({ address: CONTRACT, id: null }, { address: CONTRACT, id: 0n }),
    ).toBe(false);
    expect(
      sameMuxed({ address: CONTRACT, id: 0n }, { address: CONTRACT, id: 0n }),
    ).toBe(true);
  });

  it("rejects a G address as a muxed destination", () => {
    expect(() =>
      decodeMuxedContract(
        "GB7TTOXUFLORTNRRIH5FF665IXTPW2IU5OV5JO2GY7MTLHDP3MD4M4M5",
      ),
    ).toThrow(/W\.\.\./);
  });

  it("keys accounting by address and id, not by the raw address", () => {
    expect(muxedAccountKey(CONTRACT, 0n)).not.toBe(muxedAccountKey(CONTRACT, 1n));
  });
});

describe("machine readable receipts", () => {
  const settlement = {
    merchant: "CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    invoiceId: 1n,
    token: "CDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD",
    amount: 20_000_000n,
    paidAt: 1_700_000_000n,
    spentAfter: 20_000_000n,
    budget: 100_000_000n,
    destination: "WAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAAADTUC",
  };

  it("records one debit and the remaining budget", () => {
    const receipt = settlementReceipt({
      network: "testnet",
      vault: CONTRACT,
      worker: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
      settlement,
      ledger: 42,
      txHash: "ab".repeat(32),
      feeStroops: "10000",
    });
    expect(receipt.amount).toBe("20000000");
    expect(receipt.remaining).toBe("80000000");
    expect(receipt.feeStroops).toBe("10000");
    expect(receipt.schema).toBe("aegispq.settlement.v1");
  });

  it("rejects two paid records for the same invoice", () => {
    const record = {
      vault: CONTRACT,
      merchant: settlement.merchant,
      invoiceId: "1",
    };
    expect(() =>
      assertOneDebitPerInvoice([
        { ...record, worker: "A" },
        { ...record, worker: "B" },
      ]),
    ).toThrow(/duplicate debit/);
  });

  it("accepts distinct invoices", () => {
    expect(() =>
      assertOneDebitPerInvoice([
        { vault: CONTRACT, merchant: settlement.merchant, invoiceId: "1" },
        { vault: CONTRACT, merchant: settlement.merchant, invoiceId: "2" },
      ]),
    ).not.toThrow();
  });
});
