import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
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
      context(),
    );
    const result = response?.result as { content: Array<{ text: string }>; isError: boolean };
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toMatch(/keystore/);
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
