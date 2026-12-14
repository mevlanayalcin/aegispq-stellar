import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Keypair, nativeToScVal, scValToNative } from "@stellar/stellar-sdk";
import { describe, expect, it } from "vitest";
import { networkConfig, SorobanClient } from "../src/index.js";

const VAULT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

describe("SorobanClient read path", () => {
  it("simulates a read with an unfunded random source without getAccount", async () => {
    const methodsCalled: string[] = [];
    const expected = nativeToScVal(42n, { type: "i128" }).toXDR("base64");

    const server = createServer((req, res) => {
      let body = "";
      req.setEncoding("utf8");
      req.on("data", (chunk) => {
        body += chunk;
      });
      req.on("end", () => {
        const rpcReq = JSON.parse(body) as { id: number; method: string };
        methodsCalled.push(rpcReq.method);
        if (rpcReq.method === "simulateTransaction") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpcReq.id,
              result: {
                latestLedger: 123,
                minResourceFee: "100",
                results: [{ xdr: expected, auth: [] }],
              },
            }),
          );
          return;
        }
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: `unexpected method ${rpcReq.method}` }));
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as AddressInfo;
    try {
      const client = new SorobanClient(
        networkConfig("testnet", `http://127.0.0.1:${port}`),
        Keypair.random(),
      );
      const retval = await client.read({ vault: VAULT, fn: "get_remaining", args: [] });
      expect(scValToNative(retval)).toBe(42n);
      expect(methodsCalled).toEqual(["simulateTransaction"]);
    } finally {
      server.close();
    }
  });
});
