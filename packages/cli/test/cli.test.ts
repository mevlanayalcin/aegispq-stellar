import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Address, Networks, StrKey, TransactionBuilder, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { encodeMuxedContract } from "@aegispq/sdk";
import { describe, expect, it } from "vitest";
import { parseArgs, UsageError } from "../src/args.js";
import { dispatch } from "../src/index.js";
import { generateKeystore, describeKeystore } from "../src/keystore.js";

const CONTRACT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
const MERCHANT = "CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const TOKEN = "CDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
const WORKER = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

function stateFile(overrides: Record<string, unknown> = {}): string {
  const directory = mkdtempSync(join(tmpdir(), "aegispq-cli-"));
  const path = join(directory, "state.json");
  writeFileSync(
    path,
    JSON.stringify({
      schema: "aegispq.state.v1",
      network: "local-soroban-host",
      vault: CONTRACT,
      token: TOKEN,
      budget: "100000000",
      spent: "20000000",
      highValueThreshold: "50000000",
      ledgerSequence: 100,
      ledgerTimestamp: "1700000000",
      invoices: [
        {
          merchant: MERCHANT,
          invoiceId: "1",
          token: TOKEN,
          amount: "20000000",
          deadline: "1700086400",
          agents: [WORKER],
          status: "Paid",
          paidAt: "1700000000",
        },
        {
          merchant: MERCHANT,
          invoiceId: "2",
          token: TOKEN,
          amount: "20000000",
          deadline: "1700086400",
          agents: [WORKER],
          status: "Approved",
          paidAt: "0",
        },
      ],
      sessions: [
        {
          delegate: WORKER,
          perTxCap: "20000000",
          epochLimit: "100000000",
          windowStart: "1700000000",
          windowSpent: "20000000",
          allowedTokens: [TOKEN],
          allowedDestinations: [MERCHANT],
          expiryLedger: 10000,
          frozen: false,
          revoked: false,
        },
      ],
      receipts: [
        {
          payerVault: CONTRACT,
          invoiceId: "1",
          token: TOKEN,
          amount: "20000000",
          firstSeenAt: "1700000000",
        },
      ],
      ...overrides,
    }),
  );
  return path;
}

describe("argument parsing", () => {
  it("reads flags, booleans and the session action", () => {
    const parsed = parseArgs([
      "session",
      "register",
      "--vault",
      CONTRACT,
      "--json",
    ]);
    expect(parsed.command).toBe("session");
    expect(parsed.action).toBe("register");
    expect(parsed.flags.get("vault")).toBe(CONTRACT);
    expect(parsed.booleans.has("json")).toBe(true);
  });

  it("rejects a flag without a value", () => {
    expect(() => parseArgs(["settle", "--vault"])).toThrow(UsageError);
  });

  it("rejects a stray positional argument", () => {
    expect(() => parseArgs(["settle", "oops"])).toThrow(/positional/);
  });
});

describe("keystore", () => {
  it("writes 0600 files and never exposes a secret in its description", () => {
    const directory = mkdtempSync(join(tmpdir(), "aegispq-keys-"));
    const generated = generateKeystore({ directory, level: "Dsa65" });
    expect(generated.rootPublicKey).toHaveLength(1952 * 2);
    for (const name of ["root.json", "cosigner.json", "worker.json"]) {
      const mode = statSync(join(directory, name)).mode & 0o777;
      expect(mode).toBe(0o600);
    }
    const described = describeKeystore(directory);
    const serialized = JSON.stringify(described);
    const root = JSON.parse(readFileSync(join(directory, "root.json"), "utf8"));
    expect(serialized).not.toContain(root.secretKey);
    expect(described.rootLevel).toBe("Dsa65");
  });
});

describe("muxed addresses", () => {
  it("encodes and decodes a W address", async () => {
    const encoded = await dispatch([
      "muxed",
      "--contract",
      CONTRACT,
      "--id",
      "7",
      "--json",
    ]);
    expect(encoded.exitCode).toBe(0);
    const address = (encoded.payload as { address: string }).address;
    expect(address.startsWith("W")).toBe(true);

    const decoded = await dispatch([
      "muxed",
      "--decode",
      "--address",
      address,
      "--json",
    ]);
    expect(decoded.payload).toEqual({ contract: CONTRACT, id: "7" });
  });
});

describe("dry run", () => {
  it("allows an approved invoice inside the budget", async () => {
    const result = await dispatch([
      "dry-run",
      "--state",
      stateFile(),
      "--worker",
      WORKER,
      "--merchant",
      MERCHANT,
      "--invoice",
      "2",
      "--amount",
      "20000000",
      "--json",
    ]);
    expect(result.exitCode).toBe(0);
    expect(result.payload).toMatchObject({ allowed: true, remainingAfter: "60000000" });
  });

  it("denies a duplicate with AlreadyPaid, not a budget error", async () => {
    const result = await dispatch([
      "dry-run",
      "--state",
      stateFile(),
      "--worker",
      WORKER,
      "--merchant",
      MERCHANT,
      "--invoice",
      "1",
      "--amount",
      "20000000",
      "--json",
    ]);
    expect(result.exitCode).toBe(1);
    expect(result.payload).toMatchObject({ allowed: false, code: "AlreadyPaid", numeric: 22 });
  });

  it("denies an amount that does not match the approved terms", async () => {
    const result = await dispatch([
      "dry-run",
      "--state",
      stateFile(),
      "--worker",
      WORKER,
      "--merchant",
      MERCHANT,
      "--invoice",
      "2",
      "--amount",
      "10000000",
      "--json",
    ]);
    expect(result.payload).toMatchObject({ allowed: false, code: "AmountMismatch" });
  });

  it("decodes a valid W... muxed destination matching invoice and merchant", async () => {
    const validMerchant = StrKey.encodeContract(Buffer.alloc(32, 2));
    const path = stateFile({
      invoices: [
        {
          merchant: validMerchant,
          invoiceId: "2",
          token: TOKEN,
          amount: "20000000",
          deadline: "1700086400",
          agents: [WORKER],
          status: "Approved",
          paidAt: "0",
        },
      ],
      sessions: [
        {
          delegate: WORKER,
          perTxCap: "20000000",
          epochLimit: "100000000",
          windowStart: "1700000000",
          windowSpent: "20000000",
          allowedTokens: [TOKEN],
          allowedDestinations: [validMerchant],
          expiryLedger: 10000,
          frozen: false,
          revoked: false,
        },
      ],
    });
    const result = await dispatch([
      "dry-run",
      "--state",
      path,
      "--worker",
      WORKER,
      "--merchant",
      encodeMuxedContract(validMerchant, 2n),
      "--invoice",
      "2",
      "--amount",
      "20000000",
      "--json",
    ]);
    expect(result.exitCode).toBe(0);
    expect(result.payload).toMatchObject({ allowed: true, remainingAfter: "60000000" });
  });

  it("denies W... muxed destination with mismatched invoice id", async () => {
    const validMerchant = StrKey.encodeContract(Buffer.alloc(32, 2));
    const result = await dispatch([
      "dry-run",
      "--state",
      stateFile(),
      "--worker",
      WORKER,
      "--merchant",
      encodeMuxedContract(validMerchant, 99n),
      "--invoice",
      "2",
      "--amount",
      "20000000",
      "--json",
    ]);
    expect(result.exitCode).toBe(1);
    expect(result.payload).toMatchObject({
      allowed: false,
      code: "MuxedIdMismatch",
      numeric: 28,
    });
  });

  it("denies a malformed W... muxed destination", async () => {
    const result = await dispatch([
      "dry-run",
      "--state",
      stateFile(),
      "--worker",
      WORKER,
      "--merchant",
      "WINVALIDMUXEDADDRESS",
      "--invoice",
      "2",
      "--amount",
      "20000000",
      "--json",
    ]);
    expect(result.exitCode).toBe(1);
    expect(result.payload).toMatchObject({
      allowed: false,
      code: "NotAMuxedContractStrkey",
      numeric: 39,
    });
  });
});

describe("receipts", () => {
  it("reads a receipt from the offline state", async () => {
    const result = await dispatch([
      "receipt",
      "--merchant",
      MERCHANT,
      "--vault",
      CONTRACT,
      "--invoice",
      "1",
      "--state",
      stateFile(),
      "--json",
    ]);
    expect(result.exitCode).toBe(0);
    expect(result.payload).toMatchObject({ amount: "20000000" });
  });

  it("returns no receipt when queried with a mismatched merchant in offline state", async () => {
    const otherMerchant = StrKey.encodeContract(Buffer.alloc(32, 9));
    const result = await dispatch([
      "receipt",
      "--merchant",
      otherMerchant,
      "--vault",
      CONTRACT,
      "--invoice",
      "1",
      "--state",
      stateFile(),
      "--json",
    ]);
    expect(result.exitCode).toBe(1);
    expect(result.payload).toEqual({ receipt: null });
  });

  it("rejects a bundle with two debits for one invoice", async () => {
    const directory = mkdtempSync(join(tmpdir(), "aegispq-bundle-"));
    const path = join(directory, "bundle.json");
    writeFileSync(
      path,
      JSON.stringify({
        receipts: [
          { vault: CONTRACT, merchant: MERCHANT, invoiceId: "1", worker: "A" },
          { vault: CONTRACT, merchant: MERCHANT, invoiceId: "1", worker: "B" },
        ],
      }),
    );
    await expect(
      dispatch(["verify-receipt", "--file", path, "--json"]),
    ).rejects.toThrow(/duplicate debit/);
  });
});

describe("live RPC read with unfunded ephemeral source", () => {
  it("runs inspect and receipt without --state or --keystore", async () => {
    const validVault = StrKey.encodeContract(Buffer.alloc(32, 1));
    const validMerchant = StrKey.encodeContract(Buffer.alloc(32, 2));
    const validToken = StrKey.encodeContract(Buffer.alloc(32, 3));
    const sym = (k: string, val: xdr.ScVal) =>
      new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(k), val });
    const stateScVal = xdr.ScVal.scvMap([
      sym("budget", nativeToScVal(100_000_000n, { type: "i128" })),
      sym("high_value_threshold", nativeToScVal(50_000_000n, { type: "i128" })),
      sym("ledger_sequence", nativeToScVal(100, { type: "u32" })),
      sym("ledger_timestamp", nativeToScVal(1_700_000_000n, { type: "u64" })),
      sym("root_level", nativeToScVal(2, { type: "u32" })),
      sym("spent", nativeToScVal(20_000_000n, { type: "i128" })),
      sym("token", Address.fromString(validToken).toScVal()),
    ]).toXDR("base64");
    const remainingScVal = nativeToScVal(80_000_000n, { type: "i128" }).toXDR("base64");
    const modeScVal = nativeToScVal("ExternalRef", { type: "symbol" }).toXDR("base64");
    const receiptScVal = xdr.ScVal.scvMap([
      sym("amount", nativeToScVal(20_000_000n, { type: "i128" })),
      sym("first_seen_at", nativeToScVal(1_700_000_000n, { type: "u64" })),
      sym("invoice_id", nativeToScVal(1n, { type: "u64" })),
      sym("token", Address.fromString(validToken).toScVal()),
    ]).toXDR("base64");

    const server = createServer((req, res) => {
      let body = "";
      req.setEncoding("utf8");
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        const rpcReq = JSON.parse(body) as { id: number; method: string; params: { transaction: string } };
        if (rpcReq.method !== "simulateTransaction") {
          res.writeHead(404);
          res.end();
          return;
        }
        const parsed = TransactionBuilder.fromXDR(rpcReq.params.transaction, Networks.TESTNET);
        const op = parsed.operations[0] as { func?: { value?: { functionName?: { bytes?: Uint8Array } } } };
        const fn = Buffer.from(op?.func?.value?.functionName?.bytes ?? []).toString("utf8");
        const map: Record<string, string> = {
          get_state: stateScVal,
          get_remaining: remainingScVal,
          get_executable_mode: modeScVal,
          get_receipt: receiptScVal,
        };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpcReq.id,
            result: {
              latestLedger: 123,
              minResourceFee: "100",
              results: [{ xdr: map[fn] ?? xdr.ScVal.scvVoid().toXDR("base64"), auth: [] }],
            },
          }),
        );
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as AddressInfo;
    const rpcUrl = `http://127.0.0.1:${port}`;
    try {
      const inspected = await dispatch(["inspect", "--vault", validVault, "--rpc", rpcUrl, "--json"]);
      expect(inspected.exitCode).toBe(0);
      expect(inspected.payload).toMatchObject({
        vault: validVault,
        budget: "100000000",
        spent: "20000000",
        remaining: "80000000",
        executableMode: "ExternalRef",
      });

      const rec = await dispatch([
        "receipt",
        "--merchant",
        validMerchant,
        "--vault",
        validVault,
        "--invoice",
        "1",
        "--rpc",
        rpcUrl,
        "--json",
      ]);
      expect(rec.exitCode).toBe(0);
      expect(rec.payload).toMatchObject({
        invoiceId: "1",
        amount: "20000000",
      });
    } finally {
      server.close();
    }
  });
});
