import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { Keypair, StrKey } from "@stellar/stellar-sdk";
import { encodeMuxedContract } from "@aegispq/sdk";
import { handleRequest, parseLine } from "../src/server.js";
import type { ToolContext } from "../src/tools.js";

const CONTRACT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
const MERCHANT = "CBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
const TOKEN = "CDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";
const WORKER = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

function statePath(): string {
  const directory = mkdtempSync(join(tmpdir(), "aegispq-mcp-"));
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
    }),
  );
  return path;
}

function context(): ToolContext {
  return { network: "testnet", state: statePath() };
}

function contextWithWorkerKeystore(): ToolContext {
  const dir = mkdtempSync(join(tmpdir(), "aegispq-mcp-ks-"));
  const kp = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 7));
  writeFileSync(
    join(dir, "worker.json"),
    JSON.stringify({ publicKey: kp.publicKey(), secretKey: Buffer.from(kp.rawSecretKey()).toString("hex") }),
  );
  return {
    network: "testnet",
    rpcUrl: "http://127.0.0.1:1",
    keystore: dir,
    state: statePath(),
  };
}

describe("MCP protocol", () => {
  it("answers initialize with the tools capability", async () => {
    const response = await handleRequest(
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      context(),
    );
    expect(response?.result).toMatchObject({
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: "aegispq-mcp" },
    });
  });

  it("lists four tools with input schemas", async () => {
    const response = await handleRequest(
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      context(),
    );
    const tools = (response?.result as { tools: Array<{ name: string; inputSchema: unknown }> }).tools;
    expect(tools.map((tool) => tool.name)).toEqual([
      "get_budget",
      "dry_run_policy",
      "submit_payment",
      "get_receipt",
    ]);
    for (const tool of tools) expect(tool.inputSchema).toBeTruthy();
  });

  it("does not answer a notification", async () => {
    const response = await handleRequest(
      { jsonrpc: "2.0", method: "notifications/initialized" },
      context(),
    );
    expect(response).toBeNull();
  });

  it("rejects an unknown method with -32601", async () => {
    const response = await handleRequest(
      { jsonrpc: "2.0", id: 3, method: "resources/list" },
      context(),
    );
    expect(response?.error?.code).toBe(-32601);
  });

  it("rejects a malformed line", () => {
    expect(() => parseLine("{}")).toThrow(/JSON-RPC/);
    expect(parseLine("   ")).toBeNull();
  });
});

describe("MCP tools", () => {
  it("reads the budget from the state file", async () => {
    const response = await handleRequest(
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "get_budget", arguments: { vault: CONTRACT } },
      },
      context(),
    );
    const content = (response?.result as { content: Array<{ text: string }> }).content[0]!;
    expect(JSON.parse(content.text)).toMatchObject({
      budget: "100000000",
      spent: "20000000",
      remaining: "80000000",
      source: "state-file",
    });
  });

  it("denies a duplicate through dry_run_policy", async () => {
    const response = await handleRequest(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "dry_run_policy",
          arguments: {
            worker: WORKER,
            merchant: MERCHANT,
            invoiceId: "1",
            amount: "20000000",
          },
        },
      },
      context(),
    );
    const result = response?.result as { content: Array<{ text: string }>; isError: boolean };
    expect(result.isError).toBe(true);
    expect(JSON.parse(result.content[0]!.text)).toMatchObject({
      allowed: false,
      code: "AlreadyPaid",
      numeric: 22,
    });
  });

  it("allows a fresh invoice through dry_run_policy", async () => {
    const response = await handleRequest(
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: {
          name: "dry_run_policy",
          arguments: {
            worker: WORKER,
            merchant: MERCHANT,
            invoiceId: "2",
            amount: "20000000",
          },
        },
      },
      context(),
    );
    const result = response?.result as { content: Array<{ text: string }>; isError: boolean };
    expect(result.isError).toBe(false);
    expect(JSON.parse(result.content[0]!.text)).toEqual({ allowed: true });
  });

  it("refuses submit_payment without a worker keystore", async () => {
    const response = await handleRequest(
      {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "submit_payment",
          arguments: {
            vault: CONTRACT,
            merchant: MERCHANT,
            invoiceId: "2",
            amount: "20000000",
          },
        },
      },
      { network: "testnet", state: statePath() },
    );
    const result = response?.result as { content: Array<{ text: string }>; isError: boolean };
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toMatch(/keystore/);
  });

  it("rejects non-muxed C... destination and mismatched W... id in submit_payment", async () => {
    const ctx = contextWithWorkerKeystore();
    const nonMuxed = await handleRequest(
      {
        jsonrpc: "2.0",
        id: 71,
        method: "tools/call",
        params: {
          name: "submit_payment",
          arguments: { vault: CONTRACT, merchant: MERCHANT, invoiceId: "2", amount: "20000000" },
        },
      },
      ctx,
    );
    const nonMuxedRes = nonMuxed?.result as { content: Array<{ text: string }>; isError: boolean };
    expect(nonMuxedRes.isError).toBe(true);
    expect(JSON.parse(nonMuxedRes.content[0]!.text)).toMatchObject({
      submitted: false,
      code: "NotAMuxedContractStrkey",
      numeric: 39,
    });

    const validMerchant = StrKey.encodeContract(Buffer.alloc(32, 2));
    const wrongId = await handleRequest(
      {
        jsonrpc: "2.0",
        id: 72,
        method: "tools/call",
        params: {
          name: "submit_payment",
          arguments: {
            vault: CONTRACT,
            merchant: encodeMuxedContract(validMerchant, 99n),
            invoiceId: "2",
            amount: "20000000",
          },
        },
      },
      ctx,
    );
    const wrongIdRes = wrongId?.result as { content: Array<{ text: string }>; isError: boolean };
    expect(wrongIdRes.isError).toBe(true);
    expect(JSON.parse(wrongIdRes.content[0]!.text)).toMatchObject({
      submitted: false,
      code: "MuxedIdMismatch",
      numeric: 28,
    });
  });

  it("evaluates policy against decoded base C... when submit_payment receives valid W...", async () => {
    const dir = mkdtempSync(join(tmpdir(), "aegispq-mcp-ks2-"));
    const kp = Keypair.random();
    const validMerchant = StrKey.encodeContract(Buffer.alloc(32, 2));
    writeFileSync(
      join(dir, "worker.json"),
      JSON.stringify({ publicKey: kp.publicKey(), secretKey: Buffer.from(kp.rawSecretKey()).toString("hex") }),
    );
    const state = JSON.parse(
      (await import("node:fs")).readFileSync(statePath(), "utf8"),
    ) as Record<string, unknown>;
    (state.invoices as Array<Record<string, unknown>>)[1]!.merchant = validMerchant;
    (state.invoices as Array<Record<string, unknown>>)[1]!.agents = [kp.publicKey()];
    (state.sessions as Array<Record<string, unknown>>)[0]!.delegate = kp.publicKey();
    (state.sessions as Array<Record<string, unknown>>)[0]!.allowedDestinations = [validMerchant];
    const customState = join(dir, "state.json");
    writeFileSync(customState, JSON.stringify(state));

    const response = await handleRequest(
      {
        jsonrpc: "2.0",
        id: 73,
        method: "tools/call",
        params: {
          name: "submit_payment",
          arguments: {
            vault: CONTRACT,
            merchant: encodeMuxedContract(validMerchant, 2n),
            invoiceId: "2",
            amount: "20000000",
          },
        },
      },
      { network: "testnet", rpcUrl: "http://127.0.0.1:1", keystore: dir, state: customState },
    );
    const res = response?.result as { content: Array<{ text: string }>; isError: boolean };
    // Reaches RPC transport (unreachable 127.0.0.1:1) rather than failing policy with InvoiceNotFound.
    expect(res.isError).toBe(true);
    expect(res.content[0]!.text).not.toMatch(/InvoiceNotFound|DestinationNotAllowed|MuxedIdMismatch/);
  });

  it("recovers a receipt by invoice id", async () => {
    const response = await handleRequest(
      {
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: {
          name: "get_receipt",
          arguments: { merchant: MERCHANT, vault: CONTRACT, invoiceId: "1" },
        },
      },
      context(),
    );
    const result = response?.result as { content: Array<{ text: string }>; isError: boolean };
    expect(result.isError).toBe(false);
    expect(JSON.parse(result.content[0]!.text)).toMatchObject({
      receipt: { amount: "20000000" },
    });
  });

  it("rejects get_receipt when merchant does not match offline state", async () => {
    const otherMerchant = StrKey.encodeContract(Buffer.alloc(32, 9));
    const response = await handleRequest(
      {
        jsonrpc: "2.0",
        id: 81,
        method: "tools/call",
        params: {
          name: "get_receipt",
          arguments: { merchant: otherMerchant, vault: CONTRACT, invoiceId: "1" },
        },
      },
      context(),
    );
    const result = response?.result as { content: Array<{ text: string }>; isError: boolean };
    expect(result.isError).toBe(true);
    expect(JSON.parse(result.content[0]!.text)).toEqual({ receipt: null });
  });
});

describe("stdio framing", () => {
  it("serves initialize and tools/list over stdin", async () => {
    const child = spawn(process.execPath, ["--import", "tsx", "src/index.ts"], {
      cwd: join(import.meta.dirname, ".."),
      env: { ...process.env, AEGISPQ_STATE: statePath() },
      stdio: ["pipe", "pipe", "pipe"],
    });

    const lines: string[] = [];
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      lines.push(...chunk.split("\n").filter((line) => line.length > 0));
    });

    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} })}\n`,
    );
    child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`,
    );

    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("MCP server did not answer")), 15000);
      const check = setInterval(() => {
        if (lines.length >= 2) {
          clearInterval(check);
          clearTimeout(timer);
          resolve();
        }
      }, 50);
    });
    child.kill();

    const first = JSON.parse(lines[0]!) as { result: { serverInfo: { name: string } } };
    const second = JSON.parse(lines[1]!) as { result: { tools: unknown[] } };
    expect(first.result.serverInfo.name).toBe("aegispq-mcp");
    expect(second.result.tools).toHaveLength(4);
  });
});
