/**
 * MCP tools.
 *
 * The server is the boundary between an AI agent and the vault. It exposes
 * exactly four operations, and the two that can move money are bounded by the
 * same policy the contract enforces:
 *
 *   get_budget       read the vault budget and remaining amount
 *   dry_run_policy   ask whether a settlement would be allowed, and why not
 *   submit_payment   settle one approved invoice, after the policy check
 *   get_receipt      read the merchant's independent receipt for an invoice
 *
 * The root ML-DSA key is never loaded here. `submit_payment` uses a worker key
 * from the keystore, which is a delegate: the contract refuses anything outside
 * the registered session envelope even if this server is compromised.
 */

import { readFileSync } from "node:fs";
import { Keypair, scValToNative } from "@stellar/stellar-sdk";
import {
  decodeMuxedContract,
  decodeReceipt,
  decodeSettlement,
  decodeVaultState,
  evaluateSettlement,
  merchantReceiptCall,
  networkConfig,
  parseState,
  settlementContext,
  settlementReceipt,
  signAccountAuthorization,
  SorobanClient,
  settleCall,
  VaultError,
  type PolicyDecision,
  type SettlementReceipt,
  type VaultStateFile,
} from "@aegispq/sdk";

export interface ToolContext {
  network: string;
  rpcUrl?: string;
  keystore?: string;
  state?: string;
  /** Hard ceiling this server will submit, independent of the session cap. */
  maxPerTx?: bigint;
  /** Optional account used as the source for read-only simulations (defaults to ephemeral). */
  sourceSecret?: string;
}

export interface ToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export const TOOLS: ToolDefinition[] = [
  {
    name: "get_budget",
    description:
      "Read a vault's budget, spent amount and remaining amount. Uses the offline state file when configured, otherwise a Soroban RPC simulation.",
    inputSchema: {
      type: "object",
      properties: {
        vault: { type: "string", description: "Vault contract address (C...)" },
      },
      required: ["vault"],
    },
  },
  {
    name: "dry_run_policy",
    description:
      "Evaluate the vault's settlement policy for one invoice without touching the ledger. Returns allowed, or the exact contract error code and reason.",
    inputSchema: {
      type: "object",
      properties: {
        worker: { type: "string" },
        merchant: { type: "string" },
        invoiceId: { type: "string" },
        amount: { type: "string", description: "Amount in stroops" },
        token: { type: "string" },
      },
      required: ["worker", "merchant", "invoiceId", "amount"],
    },
  },
  {
    name: "submit_payment",
    description:
      "Settle one owner-approved invoice. Evaluates the local policy mirror before submission when AEGISPQ_STATE is set (the on-chain vault enforces every policy invariant regardless), enforces AEGISPQ_MAX_PER_TX when configured, and requires a worker keystore.",
    inputSchema: {
      type: "object",
      properties: {
        vault: { type: "string" },
        merchant: { type: "string", description: "Muxed contract destination (W...)" },
        invoiceId: { type: "string" },
        amount: { type: "string", description: "Amount in stroops" },
      },
      required: ["vault", "merchant", "invoiceId", "amount"],
    },
  },
  {
    name: "get_receipt",
    description:
      "Read the merchant's independent receipt for an invoice. This is how a replacement worker recovers a settlement whose response was lost.",
    inputSchema: {
      type: "object",
      properties: {
        merchant: { type: "string" },
        vault: { type: "string" },
        invoiceId: { type: "string" },
      },
      required: ["merchant", "vault", "invoiceId"],
    },
  },
];

export interface ToolResult {
  text: string;
  isError: boolean;
}

function requireString(args: Record<string, unknown>, name: string): string {
  const value = args[name];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${name} is required and must be a string`);
  }
  return value;
}

function requireBigInt(args: Record<string, unknown>, name: string): bigint {
  const raw = requireString(args, name);
  if (!/^\d+$/.test(raw)) throw new Error(`${name} must be a non-negative integer`);
  return BigInt(raw);
}

function stateFor(ctx: ToolContext): VaultStateFile {
  if (!ctx.state) {
    throw new Error(
      "no state file configured; set AEGISPQ_STATE or pass a state path to the server",
    );
  }
  return parseState(readFileSync(ctx.state, "utf8"), ctx.state);
}

function sourceKeypair(ctx: ToolContext): Keypair {
  if (ctx.sourceSecret) {
    return Keypair.fromSecret(ctx.sourceSecret);
  }
  if (ctx.keystore) {
    const file = JSON.parse(
      readFileSync(`${ctx.keystore}/worker.json`, "utf8"),
    ) as { secretKey: string };
    return Keypair.fromRawEd25519Seed(Buffer.from(file.secretKey, "hex"));
  }
  // Read-only simulations do not require an on-ledger funded source account.
  return Keypair.random();
}

function client(ctx: ToolContext, key: Keypair): SorobanClient {
  return new SorobanClient(networkConfig(ctx.network, ctx.rpcUrl), key);
}

export async function callTool(
  name: string,
  args: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  try {
    switch (name) {
      case "get_budget":
        return await getBudget(args, ctx);
      case "dry_run_policy":
        return dryRunPolicy(args, ctx);
      case "submit_payment":
        return await submitPayment(args, ctx);
      case "get_receipt":
        return await getReceipt(args, ctx);
      default:
        return { text: `unknown tool: ${name}`, isError: true };
    }
  } catch (error) {
    return {
      text: error instanceof Error ? error.message : String(error),
      isError: true,
    };
  }
}

async function getBudget(
  args: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  const vault = requireString(args, "vault");
  if (ctx.state) {
    const state = stateFor(ctx);
    const budget = BigInt(state.budget);
    const spent = BigInt(state.spent);
    return {
      text: JSON.stringify({
        vault: state.vault,
        budget: budget.toString(),
        spent: spent.toString(),
        remaining: (budget - spent).toString(),
        source: "state-file",
      }),
      isError: false,
    };
  }
  const rpc = client(ctx, sourceKeypair(ctx));
  const [stateValue, remaining] = await Promise.all([
    rpc.read({ vault, fn: "get_state", args: [] }),
    rpc.read({ vault, fn: "get_remaining", args: [] }),
  ]);
  const state = decodeVaultState(stateValue);
  return {
    text: JSON.stringify({
      vault,
      budget: state.budget.toString(),
      spent: state.spent.toString(),
      remaining: String(scValToNative(remaining)),
      source: "rpc",
    }),
    isError: false,
  };
}

function resolvePolicyMerchant(
  destination: string,
  invoiceId: bigint,
  requireMuxed: boolean,
): { ok: true; policyMerchant: string } | { ok: false; decision: PolicyDecision } {
  if (destination.startsWith("W")) {
    try {
      const decoded = decodeMuxedContract(destination);
      if (decoded.id !== invoiceId) {
        return {
          ok: false,
          decision: {
            allowed: false,
            code: "MuxedIdMismatch",
            numeric: VaultError.MuxedIdMismatch,
            reason: `muxed destination encodes invoice ${decoded.id}, request used ${invoiceId}`,
          },
        };
      }
      return { ok: true, policyMerchant: decoded.contract };
    } catch {
      return {
        ok: false,
        decision: {
          allowed: false,
          code: "NotAMuxedContractStrkey",
          numeric: VaultError.NotAMuxedContractStrkey,
          reason: "invalid muxed contract destination (W...)",
        },
      };
    }
  }
  if (requireMuxed) {
    return {
      ok: false,
      decision: {
        allowed: false,
        code: "NotAMuxedContractStrkey",
        numeric: VaultError.NotAMuxedContractStrkey,
        reason: "submit_payment requires a muxed contract destination (W...) matching invoiceId",
      },
    };
  }
  return { ok: true, policyMerchant: destination };
}

function dryRunPolicy(
  args: Record<string, unknown>,
  ctx: ToolContext,
): ToolResult {
  const state = stateFor(ctx);
  const worker = requireString(args, "worker");
  const merchant = requireString(args, "merchant");
  const invoiceId = requireBigInt(args, "invoiceId");
  const amount = requireBigInt(args, "amount");
  const token = typeof args.token === "string" ? args.token : state.token;
  const resolved = resolvePolicyMerchant(merchant, invoiceId, false);
  if (!resolved.ok) {
    return { text: JSON.stringify(resolved.decision), isError: true };
  }
  const decision = evaluateSettlement(
    { worker, merchant: resolved.policyMerchant, invoiceId, token, amount },
    settlementContext({ state, merchant: resolved.policyMerchant, invoiceId, worker }),
  );
  return { text: JSON.stringify(decision), isError: !decision.allowed };
}

async function submitPayment(
  args: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  const vault = requireString(args, "vault");
  const merchant = requireString(args, "merchant");
  const invoiceId = requireBigInt(args, "invoiceId");
  const amount = requireBigInt(args, "amount");

  if (ctx.maxPerTx !== undefined && amount > ctx.maxPerTx) {
    return {
      text: JSON.stringify({
        submitted: false,
        code: "ServerCapExceeded",
        reason: `amount ${amount} exceeds this server's ceiling ${ctx.maxPerTx}`,
      }),
      isError: true,
    };
  }
  if (!ctx.keystore) {
    return {
      text: "no worker keystore configured; set AEGISPQ_KEYSTORE",
      isError: true,
    };
  }

  const resolved = resolvePolicyMerchant(merchant, invoiceId, true);
  if (!resolved.ok) {
    return {
      text: JSON.stringify({ submitted: false, ...resolved.decision }),
      isError: true,
    };
  }

  const workerFile = JSON.parse(
    readFileSync(`${ctx.keystore}/worker.json`, "utf8"),
  ) as { secretKey: string };
  const worker = Keypair.fromRawEd25519Seed(Buffer.from(workerFile.secretKey, "hex"));

  if (ctx.state) {
    const state = stateFor(ctx);
    const decision = evaluateSettlement(
      {
        worker: worker.publicKey(),
        merchant: resolved.policyMerchant,
        invoiceId,
        token: state.token,
        amount,
      },
      settlementContext({
        state,
        merchant: resolved.policyMerchant,
        invoiceId,
        worker: worker.publicKey(),
      }),
    );
    if (!decision.allowed) {
      return {
        text: JSON.stringify({ submitted: false, ...decision }),
        isError: true,
      };
    }
  }

  const rpc = client(ctx, worker);
  const call = settleCall({
    vault,
    worker: worker.publicKey(),
    merchant,
    invoiceId,
    amount,
  });
  const ledger = await rpc.latestLedger();
  const auth = await signAccountAuthorization({
    call,
    keypair: worker,
    networkPassphrase: rpc.config.passphrase,
    expirationLedger: ledger + 100,
  });
  const result = await rpc.submit(call, [auth]);
  if (result.status !== "SUCCESS" || !result.returnValue) {
    return {
      text: JSON.stringify({ submitted: false, ...result }),
      isError: true,
    };
  }
  const receipt: SettlementReceipt = settlementReceipt({
    network: rpc.config.name,
    vault,
    worker: worker.publicKey(),
    settlement: decodeSettlement(result.returnValue),
    ledger: result.ledger,
    txHash: result.hash,
    feeStroops: result.feeCharged,
  });
  return {
    text: JSON.stringify({ submitted: true, hash: result.hash, receipt }),
    isError: false,
  };
}

async function getReceipt(
  args: Record<string, unknown>,
  ctx: ToolContext,
): Promise<ToolResult> {
  const merchant = requireString(args, "merchant");
  const vault = requireString(args, "vault");
  const invoiceId = requireBigInt(args, "invoiceId");

  if (ctx.state) {
    const state = stateFor(ctx);
    const record = state.receipts?.find(
      (entry) =>
        entry.payerVault === vault &&
        BigInt(entry.invoiceId) === invoiceId &&
        (entry.merchant
          ? entry.merchant === merchant
          : state.invoices.some(
              (inv) => inv.merchant === merchant && BigInt(inv.invoiceId) === invoiceId,
            )),
    );
    return {
      text: JSON.stringify({ receipt: record ?? null }),
      isError: record === undefined,
    };
  }

  const rpc = client(ctx, sourceKeypair(ctx));
  const value = await rpc.read(
    merchantReceiptCall({ merchant, vault, invoiceId }),
  );
  const native = scValToNative(value);
  if (native === null || native === undefined) {
    return { text: JSON.stringify({ receipt: null }), isError: true };
  }
  const decoded = decodeReceipt(value);
  return {
    text: JSON.stringify({
      invoiceId: decoded.invoiceId.toString(),
      token: decoded.token,
      amount: decoded.amount.toString(),
      firstSeenAt: decoded.firstSeenAt.toString(),
    }),
    isError: false,
  };
}
