#!/usr/bin/env node
/**
 * `aegispq-mcp` - MCP server entry point.
 *
 * Configuration comes from the environment so an agent host can launch it
 * without arguments:
 *
 *   AEGISPQ_NETWORK       testnet | futurenet | mainnet | local (default testnet)
 *   AEGISPQ_RPC_URL       override the network's RPC endpoint
 *   AEGISPQ_STATE         offline state file (enables dry runs without RPC)
 *   AEGISPQ_KEYSTORE      directory holding worker.json (never root.json)
 *   AEGISPQ_MAX_PER_TX    hard ceiling in stroops for submit_payment
 *   AEGISPQ_SOURCE_SECRET funded account secret for read-only simulations
 */

import { createInterface } from "node:readline";
import { handleRequest, parseLine } from "./server.js";
import type { ToolContext } from "./tools.js";

function contextFromEnv(): ToolContext {
  const max = process.env.AEGISPQ_MAX_PER_TX;
  return {
    network: process.env.AEGISPQ_NETWORK ?? "testnet",
    rpcUrl: process.env.AEGISPQ_RPC_URL,
    state: process.env.AEGISPQ_STATE,
    keystore: process.env.AEGISPQ_KEYSTORE,
    maxPerTx: max === undefined ? undefined : BigInt(max),
    sourceSecret: process.env.AEGISPQ_SOURCE_SECRET,
  };
}

function main(): void {
  const ctx = contextFromEnv();
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });

  lines.on("line", (line) => {
    let request;
    try {
      request = parseLine(line);
    } catch (error) {
      process.stdout.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32700,
            message: error instanceof Error ? error.message : String(error),
          },
        })}\n`,
      );
      return;
    }
    if (!request) return;
    void handleRequest(request, ctx).then((response) => {
      if (response) process.stdout.write(`${JSON.stringify(response)}\n`);
    });
  });
}

main();
