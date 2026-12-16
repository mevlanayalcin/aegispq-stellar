/**
 * Command implementations.
 *
 * Every command prints one JSON object on stdout when `--json` is set, and a
 * short human line otherwise. Exit codes are part of the interface:
 *
 *   0  the operation succeeded, or the policy allows the payment
 *   1  the policy denies the payment, or the ledger rejected it
 *   2  usage error
 *   3  environment error (missing file, unreachable RPC)
 */

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { Keypair, StrKey, scValToNative, xdr } from "@stellar/stellar-sdk";
import {
  assertOneDebitPerInvoice,
  decodeReceipt,
  decodeSessionView,
  decodeSettlement,
  decodeVaultState,
  encodeMuxedContract,
  decodeMuxedContract,
  evaluateSettlement,
  settlementReceipt,
  signAccountAuthorization,
  signRootAuthorization,
  approveCall,
  freezeSessionCall,
  getInvoiceCall,
  getSessionCall,
  isPaidCall,
  merchantReceiptCall,
  registerSessionCall,
  revokeInvoiceCall,
  revokeSessionCall,
  settleCall,
  VaultError,
  type SettlementReceipt,
} from "@aegispq/sdk";
import {
  addressList,
  integer,
  optional,
  required,
  type ParsedArgs,
} from "./args.js";
import {
  describeKeystore,
  generateKeystore,
  loadCosigner,
  loadRoot,
  loadWorker,
} from "./keystore.js";
import { networkConfig, SorobanClient } from "@aegispq/sdk";
import { parseState, settlementContext } from "@aegispq/sdk";

export interface CommandResult {
  exitCode: number;
  payload: unknown;
  human: string;
}

function ok(payload: unknown, human: string): CommandResult {
  return { exitCode: 0, payload, human };
}

function denied(payload: unknown, human: string): CommandResult {
  return { exitCode: 1, payload, human };
}

function clientFor(args: ParsedArgs, key: Keypair): SorobanClient {
  const network = networkConfig(
    optional(args, "network") ?? "testnet",
    optional(args, "rpc"),
  );
  return new SorobanClient(network, key);
}

function expirationFor(ledger: number): number {
  return ledger + 100;
}

export function keygen(args: ParsedArgs): CommandResult {
  const directory = required(args, "out");
  if (existsSync(directory) && readdirSync(directory).length > 0 && !args.booleans.has("force")) {
    throw new Error(`${directory} is not empty; pass --force to overwrite`);
  }
  const level = (optional(args, "level") ?? "Dsa65") as "Dsa44" | "Dsa65" | "Dsa87";
  const generated = generateKeystore({ directory, level });
  return ok(
    generated,
    `wrote ${level} root, Ed25519 co-signer and worker keys to ${directory} (mode 0600)`,
  );
}

export function muxed(args: ParsedArgs): CommandResult {
  if (args.booleans.has("decode")) {
    const address = required(args, "address");
    const decoded = decodeMuxedContract(address);
    return ok(
      { contract: decoded.contract, id: decoded.id.toString() },
      `${address} -> ${decoded.contract} id ${decoded.id}`,
    );
  }
  const contract = required(args, "contract");
  const id = integer(args, "id");
  const address = encodeMuxedContract(contract, id);
  return ok({ contract, id: id.toString(), address }, address);
}

export function dryRun(args: ParsedArgs): CommandResult {
  const state = parseState(readFileSync(required(args, "state"), "utf8"), required(args, "state"));
  const worker = required(args, "worker");
  const merchant = required(args, "merchant");
  const invoiceId = integer(args, "invoice");
  const amount = integer(args, "amount");
  const token = optional(args, "token") ?? state.token;

  let policyMerchant = merchant;
  if (merchant.startsWith("W")) {
    let decoded;
    try {
      decoded = decodeMuxedContract(merchant);
    } catch {
      const payload = {
        allowed: false,
        code: "NotAMuxedContractStrkey",
        numeric: VaultError.NotAMuxedContractStrkey,
        reason: "invalid muxed contract destination (W...)",
      };
      return denied(payload, `denied: ${payload.code} (${payload.numeric}) - ${payload.reason}`);
    }
    if (decoded.id !== invoiceId) {
      const payload = {
        allowed: false,
        code: "MuxedIdMismatch",
        numeric: VaultError.MuxedIdMismatch,
        reason: `muxed destination encodes invoice ${decoded.id}, request used ${invoiceId}`,
      };
      return denied(payload, `denied: ${payload.code} (${payload.numeric}) - ${payload.reason}`);
    }
    policyMerchant = decoded.contract;
  }

  const decision = evaluateSettlement(
    { worker, merchant: policyMerchant, invoiceId, token, amount },
    settlementContext({ state, merchant: policyMerchant, invoiceId, worker }),
  );

  if (decision.allowed) {
    return ok(
      { allowed: true, remainingAfter: (BigInt(state.budget) - BigInt(state.spent) - amount).toString() },
      `allowed: ${amount} stroops to ${policyMerchant} for invoice ${invoiceId}`,
    );
  }
  return denied(
    decision,
    `denied: ${decision.code} (${decision.numeric}) - ${decision.reason}`,
  );
}

export async function inspect(args: ParsedArgs): Promise<CommandResult> {
  const vault = required(args, "vault");
  const statePath = optional(args, "state");
  if (statePath) {
    const state = parseState(readFileSync(statePath, "utf8"), statePath);
    return ok(state, describeState(state));
  }
  const client = clientFor(args, loadWorkerOrEphemeral(args));
  const [stateValue, remaining, mode] = await Promise.all([
    client.read({ vault, fn: "get_state", args: [] }),
    client.read({ vault, fn: "get_remaining", args: [] }),
    client.read({ vault, fn: "get_executable_mode", args: [] }),
  ]);
  const state = decodeVaultState(stateValue);
  const payload = {
    vault,
    network: client.config.name,
    token: state.token,
    budget: state.budget.toString(),
    spent: state.spent.toString(),
    remaining: String(scValToNative(remaining)),
    highValueThreshold: state.highValueThreshold.toString(),
    rootLevel: state.rootLevel,
    ledgerSequence: state.ledgerSequence,
    ledgerTimestamp: state.ledgerTimestamp.toString(),
    executableMode: scValToNative(mode),
  };
  return ok(
    payload,
    `vault ${vault}: ${payload.remaining} of ${payload.budget} stroops remaining`,
  );
}

function describeState(state: ReturnType<typeof parseState>): string {
  const remaining = BigInt(state.budget) - BigInt(state.spent);
  return `vault ${state.vault}: ${remaining} of ${state.budget} stroops remaining (${state.network})`;
}

function loadWorkerOrEphemeral(args: ParsedArgs): Keypair {
  const directory = optional(args, "keystore");
  if (directory) return loadWorker(directory);
  return Keypair.random();
}

export async function receipt(args: ParsedArgs): Promise<CommandResult> {
  const merchant = required(args, "merchant");
  const vault = required(args, "vault");
  const invoiceId = integer(args, "invoice");
  const statePath = optional(args, "state");
  if (statePath) {
    const state = parseState(readFileSync(statePath, "utf8"), statePath);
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
    if (!record) return denied({ receipt: null }, "no receipt for this invoice");
    return ok(record, `receipt: ${record.amount} stroops for invoice ${invoiceId}`);
  }
  const client = clientFor(args, loadWorkerOrEphemeral(args));
  const value = await client.read(
    merchantReceiptCall({ merchant, vault, invoiceId }),
  );
  const native = scValToNative(value);
  if (native === null || native === undefined) {
    return denied({ receipt: null }, "no receipt for this invoice");
  }
  const decoded = decodeReceipt(value);
  return ok(
    {
      invoiceId: decoded.invoiceId.toString(),
      token: decoded.token,
      amount: decoded.amount.toString(),
      firstSeenAt: decoded.firstSeenAt.toString(),
    },
    `receipt: ${decoded.amount} stroops for invoice ${invoiceId}`,
  );
}

export async function settle(args: ParsedArgs): Promise<CommandResult> {
  const vault = required(args, "vault");
  const keystore = required(args, "keystore");
  const merchant = required(args, "merchant");
  const invoiceId = integer(args, "invoice");
  const amount = integer(args, "amount");
  const worker = loadWorker(keystore);

  const call = settleCall({ vault, worker: worker.publicKey(), merchant, invoiceId, amount });

  if (args.booleans.has("dry-run-only")) {
    return ok(
      { call: call.fn, args: call.args.length, worker: worker.publicKey() },
      `built ${call.fn} for invoice ${invoiceId}; not submitted (--dry-run-only)`,
    );
  }

  const client = clientFor(args, worker);
  const ledger = await client.latestLedger();
  const auth = await signAccountAuthorization({
    call,
    keypair: worker,
    networkPassphrase: client.config.passphrase,
    expirationLedger: expirationFor(ledger),
  });
  const result = await client.submit(call, [auth]);
  if (result.status !== "SUCCESS") {
    return denied(result, `settlement failed: ${result.error ?? result.status}`);
  }
  if (!result.returnValue) {
    return ok(result, `settled invoice ${invoiceId} in ${result.hash}`);
  }
  const settlement = decodeSettlement(result.returnValue);
  const receipt: SettlementReceipt = settlementReceipt({
    network: client.config.name,
    vault,
    worker: worker.publicKey(),
    settlement,
    ledger: result.ledger,
    txHash: result.hash,
    feeStroops: result.feeCharged,
  });
  return ok(
    { ...result, receipt },
    `settled invoice ${invoiceId} in ${result.hash} (ledger ${result.ledger})`,
  );
}

export async function approve(args: ParsedArgs): Promise<CommandResult> {
  const vault = required(args, "vault");
  const keystore = required(args, "keystore");
  const merchant = required(args, "merchant");
  const invoiceId = integer(args, "invoice");
  const token = required(args, "token");
  const amount = integer(args, "amount");
  const deadline = integer(args, "deadline");
  const agents = addressList(args, "agents");

  const root = loadRoot(keystore);
  const cosigner = loadCosigner(keystore);
  const call = approveCall({
    vault,
    merchant,
    invoiceId,
    token,
    amount,
    deadline,
    agents,
  });

  const client = clientFor(args, cosigner);
  const ledger = await client.latestLedger();
  const auth = await signRootAuthorization({
    call,
    level: root.level,
    mlDsaSecretKey: root.secretKey,
    ed25519SecretKey: cosigner.rawSecretKey(),
    networkPassphrase: client.config.passphrase,
    expirationLedger: expirationFor(ledger),
  });
  const result = await client.submit(call, [auth]);
  if (result.status !== "SUCCESS") {
    return denied(result, `approval failed: ${result.error ?? result.status}`);
  }
  return ok(
    result,
    `approved invoice ${invoiceId} for ${amount} stroops in ${result.hash}`,
  );
}

export async function session(args: ParsedArgs): Promise<CommandResult> {
  const vault = required(args, "vault");
  const keystore = required(args, "keystore");
  const delegate = required(args, "delegate");
  const root = loadRoot(keystore);
  const cosigner = loadCosigner(keystore);
  const client = clientFor(args, cosigner);

  if (args.action === "show") {
    const value = await client.read(getSessionCall({ vault, delegate }));
    const native = scValToNative(value);
    if (native === null || native === undefined) {
      return denied({ session: null }, `no session for ${delegate}`);
    }
    const view = decodeSessionView(value);
    return ok(
      {
        delegate,
        isActive: view.isActive,
        windowRemaining: view.windowRemaining.toString(),
        session: {
          perTxCap: view.session.perTxCap.toString(),
          epochLimit: view.session.epochLimit.toString(),
          windowStart: view.session.windowStart.toString(),
          windowSpent: view.session.windowSpent.toString(),
          expiryLedger: view.session.expiryLedger,
          frozen: view.session.frozen,
          revoked: view.session.revoked,
        },
      },
      `session ${delegate}: ${view.isActive ? "active" : "inactive"}, ${view.windowRemaining} stroops left in window`,
    );
  }

  let call;
  if (args.action === "register") {
    call = registerSessionCall({
      vault,
      delegate,
      perTxCap: integer(args, "per-tx-cap"),
      epochLimit: integer(args, "epoch-limit"),
      allowedTokens: addressList(args, "tokens"),
      allowedDestinations: addressList(args, "destinations"),
      expiryLedger: Number(integer(args, "expiry-ledger")),
    });
  } else if (args.action === "freeze") {
    call = freezeSessionCall({ vault, delegate, frozen: true });
  } else if (args.action === "revoke") {
    call = revokeSessionCall({ vault, delegate });
  } else {
    throw new Error(`unknown session action: ${args.action}`);
  }

  const ledger = await client.latestLedger();
  const auth = await signRootAuthorization({
    call,
    level: root.level,
    mlDsaSecretKey: root.secretKey,
    ed25519SecretKey: cosigner.rawSecretKey(),
    networkPassphrase: client.config.passphrase,
    expirationLedger: expirationFor(ledger),
  });
  const result = await client.submit(call, [auth]);
  if (result.status !== "SUCCESS") {
    return denied(result, `session ${args.action} failed: ${result.error ?? result.status}`);
  }
  return ok(result, `session ${args.action} for ${delegate} in ${result.hash}`);
}

export async function revokeInvoice(args: ParsedArgs): Promise<CommandResult> {
  const vault = required(args, "vault");
  const keystore = required(args, "keystore");
  const merchant = required(args, "merchant");
  const invoiceId = integer(args, "invoice");
  const root = loadRoot(keystore);
  const cosigner = loadCosigner(keystore);
  const client = clientFor(args, cosigner);
  const call = revokeInvoiceCall({ vault, merchant, invoiceId });
  const ledger = await client.latestLedger();
  const auth = await signRootAuthorization({
    call,
    level: root.level,
    mlDsaSecretKey: root.secretKey,
    ed25519SecretKey: cosigner.rawSecretKey(),
    networkPassphrase: client.config.passphrase,
    expirationLedger: expirationFor(ledger),
  });
  const result = await client.submit(call, [auth]);
  if (result.status !== "SUCCESS") {
    return denied(result, `revoke failed: ${result.error ?? result.status}`);
  }
  return ok(result, `revoked invoice ${invoiceId} in ${result.hash}`);
}

export function verifyReceipt(args: ParsedArgs): CommandResult {
  const path = required(args, "file");
  const bundle = JSON.parse(readFileSync(path, "utf8")) as {
    receipts?: Array<{
      vault: string;
      merchant: string;
      invoiceId: string;
      worker?: string;
      amount?: string;
    }>;
  };
  const receipts = bundle.receipts ?? [];
  assertOneDebitPerInvoice(receipts);
  return ok(
    { receipts: receipts.length, uniqueInvoices: new Set(receipts.map((r) => `${r.vault}/${r.merchant}/${r.invoiceId}`)).size },
    `${receipts.length} receipts, one debit per invoice`,
  );
}

export function keystoreInfo(args: ParsedArgs): CommandResult {
  const directory = required(args, "keystore");
  const described = describeKeystore(directory);
  return ok(described, `keystore ${directory}: ${described.rootLevel} root ${described.rootPublicKey.slice(0, 16)}...`);
}

/** Read-only helpers used by the MCP server and the demo. */
export async function readInvoice(params: {
  client: SorobanClient;
  vault: string;
  merchant: string;
  invoiceId: bigint;
}): Promise<unknown> {
  const [invoice, paid] = await Promise.all([
    params.client.read(
      getInvoiceCall({
        vault: params.vault,
        merchant: params.merchant,
        invoiceId: params.invoiceId,
      }),
    ),
    params.client.read(
      isPaidCall({
        vault: params.vault,
        merchant: params.merchant,
        invoiceId: params.invoiceId,
      }),
    ),
  ]);
  return { invoice: scValToNative(invoice), paid: scValToNative(paid) };
}

export { StrKey, xdr };
