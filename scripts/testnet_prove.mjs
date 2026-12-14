#!/usr/bin/env node
/**
 * AegisPQ Testnet proof run.
 *
 * This script performs the complete Testnet evidence sequence against the
 * Soroban Testnet RPC and records only real chain observations:
 *
 *   1. Protocol 30 check via JSON-RPC `getVersionInfo`
 *   2. Upload the vault, merchant and fleet WASM binaries
 *   3. Deploy aegis-merchant and aegis-fleet
 *   4. Register `aegis-vault-v1` as a CAP-85 executable reference
 *   5. Deploy vault v1 and v2 from the fleet ExternalRef
 *   6. Fund vault v1 through the native XLM SAC
 *   7. Approve invoice 1, register sessions for worker A and B
 *   8. Worker A settles invoice 1; worker B retries and is rejected
 *      on-chain simulation with Error(Contract, #22) (AlreadyPaid)
 *   9. CAP-84 muxed deposit route to `<vault, 42>`
 *  10. Same-ledger session freeze for worker B
 *  11. Fleet executable-reference TTL extension and vault v2 opt-out
 *      detach to a pinned WASM hash
 *  12. Protocol 30 host cost simulations and client sign/verify timings
 *
 * Evidence written by this script:
 *   evidence/testnet/proof.json
 *   apps/web/public/data/proof.json
 *   evidence/testnet/benchmark.json
 *   apps/web/public/data/benchmark.json
 *   benches/results.json (host block updated)
 *
 * Secrets stay in memory only. Secret keys are never written to disk, logged,
 * or included in the evidence documents.
 *
 * Usage:
 *   node scripts/testnet_prove.mjs                 # full Testnet proof run
 *   node scripts/testnet_prove.mjs --self-check    # offline SDK/XDR self-check
 *
 * Optional environment:
 *   AEGISPQ_RPC_URL       override the Testnet Soroban RPC URL
 *   STELLAR_SOURCE_SECRET funded source account secret (otherwise resolved
 *                         with `stellar keys secret aegispq-personal`)
 *   STELLAR_BIN           override the `stellar` CLI binary path
 */

import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import {
  Address,
  Asset,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  authorizeEntry,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  MlDsaSizes,
  SorobanClient,
  addressArg,
  approveCall,
  authMessage,
  classicalKey,
  decodeReceipt,
  decodeSessionView,
  decodeSettlement,
  decodeVaultState,
  deployVaultMessage,
  depositMuxedCall,
  domainContext,
  encodeMuxedContract,
  executeUpgradeMessage,
  extendExecutableRefMessage,
  freezeSessionCall,
  fromHex,
  getSessionCall,
  i128Arg,
  invokeOperation,
  keygen,
  merchantBalanceCall,
  merchantReceiptCall,
  mlDsaPublicKey,
  muxedBalanceCall,
  networkConfig,
  networkId,
  proposeUpgradeMessage,
  readCall,
  registerExecutableMessage,
  registerSessionCall,
  settleCall,
  sign as signMlDsa,
  signAccountAuthorization,
  signFleetProof,
  signRootAuthorization,
  stringArg,
  toHex,
  u32Arg,
  u64Arg,
  vecArg,
  verify as verifyMlDsa,
} from "@aegispq/sdk";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const rpcUrl = process.env.AEGISPQ_RPC_URL ?? "https://soroban-testnet.stellar.org";
const NETWORK_PASSPHRASE = Networks.TESTNET;
let server;
const transactions = [];

const BASE_FEE = "10000";
const INSTALL_WASM_DIR = "target/wasm32v1-none/release";
const TAG = "aegis-vault-v1";
const BENCH_ITERATIONS = 10;
const EXPLORER_TX = "https://stellar.expert/explorer/testnet/tx/";

function sanitizeRpcOrigin(value) {
  try {
    return new URL(value).origin;
  } catch {
    return "invalid-rpc-origin";
  }
}

const publicRpcOrigin = sanitizeRpcOrigin(rpcUrl);

function redactRpcUrl(message, raw = rpcUrl, origin = publicRpcOrigin) {
  let text = String(message);
  if (raw) text = text.split(raw).join(origin);
  return text.replace(/(https?:\/\/)[^/@\s]+@/g, "$1[redacted]@");
}

let source;
let sdkClient;
let sourceSigners;
let cosigner;
let root65;
let root65Key;
let root44;
let root87;
let fleetId;
let xlmSac;

function sleep(ms) {
  return new Promise((resolveSleep) => {
    setTimeout(resolveSleep, ms);
  });
}

function assert(condition, message) {
  if (!condition) throw new Error(`assertion failed: ${message}`);
}

function assertBigInt(actual, expected, label) {
  if (BigInt(actual) !== BigInt(expected)) {
    throw new Error(
      `assertion failed: ${label}: expected ${expected.toString()}, got ${actual?.toString?.() ?? String(actual)}`,
    );
  }
}

function assertString(actual, expected, label) {
  if (actual !== expected) {
    throw new Error(`assertion failed: ${label}: expected ${expected}, got ${actual}`);
  }
}

function nonNegativeInteger(value, label) {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    !Number.isSafeInteger(value) ||
    value < 0
  ) {
    throw new Error(`${label} must be a finite non-negative integer, got ${String(value)}`);
  }
  return value;
}

function nonNegativeFiniteNumber(value, label) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new Error(`${label} must be a finite non-negative number, got ${String(value)}`);
  }
  return value;
}

function numericString(value, label) {
  const text = typeof value === "string" ? value : String(value);
  if (!/^\d+$/.test(text)) {
    throw new Error(`${label} must be a non-negative numeric string, got ${text}`);
  }
  return text;
}

function extractFeeCharged(resultXdr) {
  if (!resultXdr || resultXdr.feeCharged === undefined || resultXdr.feeCharged === null) {
    throw new Error("transaction result is missing resultXdr.feeCharged");
  }
  const raw = resultXdr.feeCharged;
  if (typeof raw !== "bigint" && typeof raw !== "number") {
    throw new Error(`resultXdr.feeCharged must be numeric, got ${typeof raw}`);
  }
  return numericString(raw.toString(), "resultXdr.feeCharged");
}

function assertTxHash(hash, label) {
  if (typeof hash !== "string" || !/^[0-9a-f]{64}$/.test(hash)) {
    throw new Error(`${label}: invalid transaction hash ${String(hash)}`);
  }
  return hash;
}

function leadingContractErrorCode(errorText) {
  const firstLine = String(errorText).split(/\r?\n/, 1)[0].trim();
  const match = /^HostError:\s*Error\(Contract,\s*#(\d+)\)/.exec(firstLine);
  return match ? Number(match[1]) : null;
}

function assertLeadingContractError(errorText, expectedCode, expectedName, label) {
  const firstLine = String(errorText).split(/\r?\n/, 1)[0].trim();
  const code = leadingContractErrorCode(errorText);
  if (code !== expectedCode) {
    throw new Error(
      `${label}: expected leading "HostError: Error(Contract, #${expectedCode})" (${expectedName}), got "${firstLine}"`,
    );
  }
  return code;
}

async function readStateArchivalSettings() {
  // LedgerKey.configSetting(configSettingStateArchival) is the network config
  // entry carrying maxEntryTtl (XDR: StateArchivalSettings.maxEntryTtl).
  const key = xdr.LedgerKey.configSetting(
    new xdr.LedgerKeyConfigSetting({
      configSettingId: xdr.ConfigSettingId.configSettingStateArchival,
    }),
  );
  const response = await server.getLedgerEntries(key);
  const entry = response.entries[0];
  if (!entry || !entry.val || entry.val.type !== "configSetting") {
    throw new Error("could not read state archival settings from Testnet RPC");
  }
  const config = entry.val.configSetting;
  if (!config || config.type !== "configSettingStateArchival") {
    throw new Error("RPC config setting is not stateArchivalSettings");
  }
  const settings = config.stateArchivalSettings;
  return {
    maxEntryTtl: nonNegativeInteger(
      settings.maxEntryTtl,
      "stateArchival.maxEntryTtl",
    ),
    minPersistentTtl: nonNegativeInteger(
      settings.minPersistentTtl,
      "stateArchival.minPersistentTtl",
    ),
  };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? (sorted[middle - 1] + sorted[middle]) / 2
    : sorted[middle];
}

function resolveStellarBinary() {
  if (process.env.STELLAR_BIN) return process.env.STELLAR_BIN;
  const dirs = (process.env.PATH ?? "").split(":");
  for (const dir of dirs) {
    if (!dir) continue;
    const candidate = join(dir, "stellar");
    if (existsSync(candidate)) return candidate;
  }
  throw new Error(
    "stellar CLI not found on PATH; set STELLAR_BIN or STELLAR_SOURCE_SECRET",
  );
}

function loadSourceKeypair() {
  const fromEnv = process.env.STELLAR_SOURCE_SECRET;
  if (fromEnv && fromEnv.trim() !== "") {
    return Keypair.fromSecret(fromEnv.trim());
  }
  const output = execFileSync(
    resolveStellarBinary(),
    ["keys", "secret", "aegispq-personal"],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
  ).trim();
  if (!output) {
    throw new Error("stellar keys secret aegispq-personal returned empty output");
  }
  return Keypair.fromSecret(output);
}

async function fetchVersionInfo() {
  const response = await fetch(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getVersionInfo" }),
  });
  if (!response.ok) {
    throw new Error(`getVersionInfo returned HTTP ${response.status}`);
  }
  const payload = await response.json();
  if (payload.error) {
    throw new Error(`getVersionInfo RPC error: ${JSON.stringify(payload.error)}`);
  }
  const result = payload.result ?? {};
  const protocolVersion = Number(result.protocolVersion ?? result.protocol_version);
  assert(
    protocolVersion === 30,
    `expected protocolVersion 30 from getVersionInfo, got ${protocolVersion}`,
  );
  return { ...result, protocolVersion };
}

async function accountExistsOnLedger(publicKey) {
  const ledgerKey = xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({
      accountId: Keypair.fromPublicKey(publicKey).xdrPublicKey(),
    }),
  );
  const response = await server.getLedgerEntries(ledgerKey);
  return response.entries.length > 0;
}

async function fundWithFriendbot(keypair, label) {
  const publicKey = keypair.publicKey();
  if (await accountExistsOnLedger(publicKey)) return;

  let lastError = null;
  let funded = false;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      const response = await fetch(
        `https://friendbot.stellar.org/?addr=${encodeURIComponent(publicKey)}`,
      );
      const text = await response.text();
      if (response.ok) {
        funded = true;
        break;
      }
      lastError = new Error(
        `friendbot ${label} returned HTTP ${response.status}: ${text.slice(0, 200)}`,
      );
      if (await accountExistsOnLedger(publicKey)) return;
      if (response.status === 429) {
        await sleep(1500 * attempt);
      } else {
        await sleep(1000 * attempt);
      }
    } catch (error) {
      lastError = error instanceof Error ? error : new Error(String(error));
      await sleep(1000 * attempt);
    }
  }

  if (!funded) {
    if (await accountExistsOnLedger(publicKey)) return;
    throw lastError ?? new Error(`friendbot did not fund ${label}`);
  }

  for (let poll = 0; poll < 60; poll += 1) {
    if (await accountExistsOnLedger(publicKey)) return;
    await sleep(1000);
  }
  throw new Error(`friendbot accepted ${label} but the account did not appear on ledger`);
}

function simulationMetrics(simulation) {
  const transactionData = simulation.transactionData.build();
  const resources = transactionData.resources;
  if (!resources) {
    throw new Error("simulation returned no Soroban resources");
  }
  return {
    cpuInstructions: nonNegativeInteger(
      resources.instructions,
      "simulation.resources.instructions",
    ),
    readBytes: nonNegativeInteger(
      resources.diskReadBytes,
      "simulation.resources.diskReadBytes",
    ),
    writeBytes: nonNegativeInteger(
      resources.writeBytes,
      "simulation.resources.writeBytes",
    ),
    minResourceFeeStroops: numericString(
      simulation.minResourceFee,
      "simulation.minResourceFee",
    ),
  };
}

function credentialAddress(entry) {
  const credentials = entry.credentials;
  if (!credentials || typeof credentials.type !== "string") {
    throw new Error("authorization entry is missing string credentials.type");
  }
  if (
    credentials.type === "sorobanCredentialsAddress" ||
    credentials.type === "sorobanCredentialsAddressV2"
  ) {
    return Address.fromScAddress(credentials.value.address).toString();
  }
  if (credentials.type === "sorobanCredentialsAddressWithDelegates") {
    return Address.fromScAddress(credentials.value.addressCredentials.address).toString();
  }
  if (credentials.type === "sorobanCredentialsSourceAccount") {
    return null;
  }
  throw new Error(`unsupported authorization credential type ${credentials.type}`);
}

async function buildBaseTx(txSource, operation) {
  const account = await server.getAccount(txSource.publicKey());
  return new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(operation)
    .setTimeout(60)
    .build();
}

async function prepareOperation({ txSource, opForAuth, auth = [], signers = {} }) {
  let tx = await buildBaseTx(txSource, opForAuth(auth));
  let simulation = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(simulation)) {
    throw new Error(`simulation failed: ${simulation.error}`);
  }

  let finalAuth = auth;
  if (finalAuth.length === 0 && simulation.result?.auth?.length) {
    const validUntil = simulation.latestLedger + 1000;
    finalAuth = [];
    for (const entry of simulation.result.auth) {
      if (entry.credentials.type === "sorobanCredentialsSourceAccount") {
        finalAuth.push(entry);
        continue;
      }
      const address = credentialAddress(entry);
      const signer = address ? signers[address] : undefined;
      if (signer) {
        finalAuth.push(
          await authorizeEntry(
            entry,
            signer,
            validUntil,
            NETWORK_PASSPHRASE,
          ),
        );
      } else {
        finalAuth.push(entry);
      }
    }

    tx = await buildBaseTx(txSource, opForAuth(finalAuth));
    simulation = await server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(simulation)) {
      throw new Error(`simulation failed after signing auth: ${simulation.error}`);
    }
  }

  const metrics = simulationMetrics(simulation);
  const prepared = rpc.assembleTransaction(tx, simulation).build();
  prepared.sign(txSource);
  return { prepared, simulation, metrics, tx };
}

async function submitPrepared(prepared) {
  let lastHash = "";

  for (let attempt = 0; attempt < 3; attempt += 1) {
    const sent = await server.sendTransaction(prepared);
    lastHash = sent.hash;
    if (sent.status === "ERROR") {
      const detail = sent.errorResult
        ? sent.errorResult.toXdr("base64")
        : String(sent.status);
      throw new Error(`transaction ${sent.hash} rejected: ${detail}`);
    }
    if (sent.status === "TRY_AGAIN_LATER") {
      await sleep(1500);
      continue;
    }

    for (let poll = 0; poll < 90; poll += 1) {
      const response = await server.getTransaction(sent.hash);
      if (response.status === "SUCCESS") {
        return {
          hash: assertTxHash(sent.hash, "submitted transaction"),
          status: "SUCCESS",
          ledger: nonNegativeInteger(response.ledger, "submitted transaction ledger"),
          feeCharged: extractFeeCharged(response.resultXdr),
          returnValue: response.returnValue,
        };
      }
      if (response.status === "FAILED") {
        const detail = response.resultXdr
          ? response.resultXdr.toXdr("base64")
          : "transaction failed";
        throw new Error(
          `transaction ${sent.hash} failed at ledger ${response.ledger}: ${detail}`,
        );
      }
      await sleep(1000);
    }
    throw new Error(`timed out waiting for transaction ${sent.hash}`);
  }
  throw new Error(`transaction ${lastHash} was not accepted after retries`);
}

function recordTransaction(result, { label, contract, fn, minResourceFeeStroops = null }) {
  const record = {
    hash: assertTxHash(result.hash, `${label} transaction`),
    label,
    ledger: nonNegativeInteger(result.ledger, `${label} ledger`),
    status: result.status,
    contract,
    fn,
    feeStroops: numericString(result.feeCharged, `${label} feeCharged`),
    minResourceFeeStroops,
    explorerUrl: `${EXPLORER_TX}${result.hash}`,
  };
  transactions.push(record);
  console.log(`PASS ${label}: ${result.hash} (ledger ${result.ledger})`);
}

async function submitOperation({
  txSource,
  opForAuth,
  auth = [],
  signers = {},
  label,
  contract,
  fn,
}) {
  const { prepared, metrics } = await prepareOperation({
    txSource,
    opForAuth,
    auth,
    signers,
  });
  const result = await submitPrepared(prepared);
  recordTransaction(result, {
    label,
    contract,
    fn,
    minResourceFeeStroops: metrics?.minResourceFeeStroops ?? null,
  });
  return { ...result, metrics };
}

async function submitContractCall({ call, txSource = source, auth = [], label }) {
  return submitOperation({
    txSource,
    opForAuth: (entries) => invokeOperation(call, entries),
    auth,
    signers: sourceSigners,
    label,
    contract: call.vault,
    fn: call.fn,
  });
}

async function submitRootCall({ call, level, rootKey, label }) {
  const latest = await sdkClient.latestLedger();
  const auth = await signRootAuthorization({
    call,
    level,
    mlDsaSecretKey: rootKey.secretKey,
    ed25519SecretKey: cosigner.rawSecretKey(),
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: latest + 1000,
  });
  return submitOperation({
    txSource: source,
    opForAuth: (entries) => invokeOperation(call, entries),
    auth: [auth],
    signers: sourceSigners,
    label,
    contract: call.vault,
    fn: call.fn,
  });
}

async function submitAccountCall({ call, keypair, label }) {
  const latest = await sdkClient.latestLedger();
  const auth = await signAccountAuthorization({
    call,
    keypair,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: latest + 1000,
  });
  return submitOperation({
    txSource: keypair,
    opForAuth: (entries) => invokeOperation(call, entries),
    auth: [auth],
    signers: { ...sourceSigners, [keypair.publicKey()]: keypair },
    label,
    contract: call.vault,
    fn: call.fn,
  });
}

async function readContract(call) {
  return sdkClient.read(call);
}

function decodeContractAddress(scVal) {
  if (!scVal) throw new Error("deployment returned no address");
  const address = Address.fromScVal(scVal);
  const contractId = address.toString();
  if (!StrKey.isValidContract(contractId)) {
    throw new Error(`deployment returned a non-contract address: ${contractId}`);
  }
  return contractId;
}

function decodeWasmHash(scVal, label) {
  if (!scVal) throw new Error(`${label}: missing wasm hash return value`);
  const native = scValToNative(scVal);
  const bytes = native instanceof Uint8Array ? native : new Uint8Array(native ?? []);
  if (bytes.length !== 32) {
    throw new Error(`${label}: expected 32-byte wasm hash, got ${bytes.length}`);
  }
  return toHex(bytes);
}

function decodeExecutableMode(scVal) {
  const native = scValToNative(scVal);
  if (native === null || native === undefined) {
    throw new Error("executable mode is missing");
  }
  if (!Array.isArray(native) || native.length < 1) {
    throw new Error(`unexpected executable mode encoding: ${String(native)}`);
  }
  const variant = String(native[0]);
  if (variant === "Attached") {
    return { variant, tag: String(native[1]) };
  }
  if (variant === "Pinned") {
    const raw = native[1];
    if (!(raw instanceof Uint8Array)) {
      throw new Error("Pinned executable mode did not carry bytes");
    }
    return { variant, wasmHash: toHex(raw) };
  }
  throw new Error(`unknown executable mode variant: ${variant}`);
}

async function uploadWasmBytes({ name, wasm, label, relativePath }) {
  const localHash = createHash("sha256").update(wasm).digest("hex");
  const result = await submitOperation({
    txSource: source,
    opForAuth: (entries) =>
      Operation.uploadContractWasm({ wasm, auth: entries }),
    auth: [],
    signers: sourceSigners,
    label,
    contract: `wasm:${name}`,
    fn: "uploadContractWasm",
  });
  const returnedHash = decodeWasmHash(result.returnValue, label);
  assertString(returnedHash, localHash, `${label} returned wasm hash matches local SHA-256`);
  return { localHash, returnedHash, result, relativePath };
}

async function uploadWasm({ name, path, label }) {
  const wasm = readFileSync(path);
  return uploadWasmBytes({
    name,
    wasm,
    label,
    relativePath: `${INSTALL_WASM_DIR}/${name}`,
  });
}

function appendWasmCustomSection(wasmBytes, sectionName, payloadBytes) {
  const nameBuf = Buffer.from(sectionName, "utf8");
  const dataBuf = Buffer.from(payloadBytes);
  const body = Buffer.concat([Buffer.from([nameBuf.length]), nameBuf, dataBuf]);
  if (body.length >= 128) {
    throw new Error(`custom section body length ${body.length} requires multi-byte ULEB128`);
  }
  return Buffer.concat([Buffer.from(wasmBytes), Buffer.from([0x00, body.length]), body]);
}

async function nextFleetAuth() {
  const nonceVal = await readContract(readCall({ vault: fleetId, fn: "nonce" }));
  const nonce = BigInt(scValToNative(nonceVal));
  const expiryLedger = (await sdkClient.latestLedger()) + 1000;
  return { nonce, expiryLedger };
}

async function deployCustomContract({ wasmHash, constructorArgs, label }) {
  const salt = randomBytes(32);
  const { prepared } = await prepareOperation({
    txSource: source,
    opForAuth: (entries) =>
      Operation.createCustomContract({
        address: Address.fromString(source.publicKey()),
        wasmHash: fromHex(wasmHash),
        constructorArgs,
        salt,
        auth: entries,
      }),
    auth: [],
    signers: sourceSigners,
  });
  const result = await submitPrepared(prepared);
  const contractId = decodeContractAddress(result.returnValue);
  recordTransaction(result, {
    label,
    contract: contractId,
    fn: "createCustomContract",
  });
  return { contractId, result };
}

function vaultConstructorArgs(level, rootKey, token) {
  // Order matches contracts/aegis-vault/src/lib.rs::__constructor (lines 139-147):
  // root_key, classical_key, token, budget, high_value_threshold, executable_tag.
  return vecArg([
    mlDsaPublicKey(level, rootKey.publicKey),
    classicalKey("Ed25519", cosigner.rawPublicKey()),
    addressArg(token),
    i128Arg(50_000_000n),
    i128Arg(20_000_000n),
    stringArg(TAG),
  ]);
}

async function deployVaultFromFleet({ label, level, rootKey }) {
  const salt = randomBytes(32);
  const ctorArgs = vaultConstructorArgs(level, rootKey, xlmSac);
  const { nonce, expiryLedger } = await nextFleetAuth();
  const proof = signFleetProof({
    level: "Dsa65",
    mlDsaSecretKey: root65.secretKey,
    ed25519SecretKey: cosigner.rawSecretKey(),
    contractAddress: fleetId,
    networkPassphrase: NETWORK_PASSPHRASE,
    message: deployVaultMessage(salt, ctorArgs, nonce, expiryLedger),
    nonce,
    expiryLedger,
  });
  const call = {
    vault: fleetId,
    fn: "deploy_vault",
    args: [
      proof,
      xdr.ScVal.scvBytes(salt),
      ctorArgs,
    ],
  };
  const { prepared } = await prepareOperation({
    txSource: source,
    opForAuth: (entries) => invokeOperation(call, entries),
    auth: [],
    signers: sourceSigners,
  });
  const result = await submitPrepared(prepared);
  const vaultId = decodeContractAddress(result.returnValue);
  recordTransaction(result, {
    label,
    contract: fleetId,
    fn: "deploy_vault",
  });
  return { vaultId, result, salt };
}

async function simulateOperation({ txSource, call, auth = [], signers = {} }) {
  const { simulation, metrics } = await prepareOperation({
    txSource,
    opForAuth: (entries) => invokeOperation(call, entries),
    auth,
    signers,
  });
  return { simulation, metrics };
}

async function measureSync(fn) {
  const samples = [];
  for (let i = 0; i < BENCH_ITERATIONS; i += 1) {
    const start = performance.now();
    fn();
    samples.push(performance.now() - start);
  }
  return median(samples);
}

async function measureAsync(fn) {
  const samples = [];
  for (let i = 0; i < BENCH_ITERATIONS; i += 1) {
    const start = performance.now();
    await fn();
    samples.push(performance.now() - start);
  }
  return median(samples);
}

function setBudgetCall(vault) {
  return { vault, fn: "set_budget", args: [i128Arg(60_000_000n)] };
}

function selfCheckMap(entries) {
  return xdr.ScVal.scvMap(
    entries.map(
      ([key, val]) =>
        new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(key), val }),
    ),
  );
}

async function runSelfCheck() {
  console.log("AegisPQ offline SDK self-check");

  const rawUrl = "https://user:secret@example.com:8443/rpc/key?token=abc";
  const sanitized = sanitizeRpcOrigin(rawUrl);
  assertString(sanitized, "https://example.com:8443", "sanitized RPC origin");
  assert(!sanitized.includes("secret") && !sanitized.includes("/rpc"), "RPC origin drops credentials and path");
  assertString(
    redactRpcUrl(`connect ${rawUrl} failed`, rawUrl, "https://example.com:8443"),
    "connect https://example.com:8443 failed",
    "redactRpcUrl removes credentials, path and query",
  );

  let rejected = false;
  try {
    nonNegativeInteger(-1, "self-check metric");
  } catch {
    rejected = true;
  }
  assert(rejected, "nonNegativeInteger rejects negative values");
  rejected = false;
  try {
    numericString("12x", "self-check fee");
  } catch {
    rejected = true;
  }
  assert(rejected, "numericString rejects non-numeric fees");

  const vault = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
  const merchant = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526";
  const token = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";

  for (const level of ["Dsa44", "Dsa65", "Dsa87"]) {
    const pair = keygen(level);
    assert(
      pair.publicKey.length === MlDsaSizes[level].publicKey,
      `${level} public key size`,
    );
    const context = domainContext({
      networkId: networkId(NETWORK_PASSPHRASE),
      contractAddress: vault,
    });
    const message = authMessage(level, new Uint8Array(32).fill(7));
    const signature = signMlDsa(level, message, pair.secretKey, context);
    assert(
      verifyMlDsa(level, signature, message, pair.publicKey, context),
      `${level} sign/verify roundtrip`,
    );
  }

  const worker = Keypair.random();
  const operator = Keypair.random();
  const ml65 = keygen("Dsa65");
  const edSeed = operator.rawSecretKey();

  const approve = approveCall({
    vault,
    merchant,
    invoiceId: 1n,
    token,
    amount: 10_000_000n,
    deadline: 2_000_000_000n,
    agents: [worker.publicKey()],
  });
  assert(approve.args.length === 6, "approveCall argument count");
  const approveAuth = await signRootAuthorization({
    call: approve,
    level: "Dsa65",
    mlDsaSecretKey: ml65.secretKey,
    ed25519SecretKey: edSeed,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: 1000,
  });
  assertString(
    approveAuth.credentials.type,
    "sorobanCredentialsAddressWithDelegates",
    "root authorization credential type",
  );
  assertString(credentialAddress(approveAuth), vault, "root authorization credential address");
  const invokeOp = invokeOperation(approve, [approveAuth]);
  assert(invokeOp.toXdr("hex").length > 0, "invokeOperation builds XDR");

  const muxed = encodeMuxedContract(merchant, 1n);
  assert(StrKey.isValidMuxedContract(muxed), "muxed contract address is valid W... strkey");
  const settle = settleCall({
    vault,
    worker: worker.publicKey(),
    merchant: muxed,
    invoiceId: 1n,
    amount: 10_000_000n,
  });
  const accountAuth = await signAccountAuthorization({
    call: settle,
    keypair: worker,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: 1000,
  });
  assertString(
    accountAuth.credentials.type,
    "sorobanCredentialsAddress",
    "account authorization credential type",
  );
  assertString(
    credentialAddress(accountAuth),
    worker.publicKey(),
    "account authorization credential address",
  );

  assert(
    registerSessionCall({
      vault,
      delegate: worker.publicKey(),
      perTxCap: 15_000_000n,
      epochLimit: 30_000_000n,
      allowedTokens: [token],
      allowedDestinations: [merchant],
      expiryLedger: 1000,
    }).args.length === 6,
    "registerSessionCall argument count",
  );
  assert(
    freezeSessionCall({ vault, delegate: worker.publicKey(), frozen: true }).args.length === 2,
    "freezeSessionCall argument count",
  );
  assert(
    depositMuxedCall({
      vault,
      from: worker.publicKey(),
      to: encodeMuxedContract(vault, 42n),
      token,
      amount: 5_000_000n,
    }).args.length === 4,
    "depositMuxedCall argument count",
  );
  assert(
    merchantReceiptCall({ merchant, vault, invoiceId: 1n }).args.length === 2,
    "merchantReceiptCall argument count",
  );
  assert(
    merchantBalanceCall({ merchant, token }).args.length === 1,
    "merchantBalanceCall argument count",
  );
  assert(
    getSessionCall({ vault, delegate: worker.publicKey() }).args.length === 1,
    "getSessionCall argument count",
  );
  assert(
    muxedBalanceCall({ vault, address: vault, id: 42n }).args.length === 2,
    "muxedBalanceCall argument count",
  );
  assert(readCall({ vault, fn: "get_state" }).args.length === 0, "readCall argument count");

  for (const message of [
    registerExecutableMessage(TAG, fromHex("00".repeat(32)), 0n, 1000),
    extendExecutableRefMessage(TAG, 123_456, 234_567, 1n, 1000),
    proposeUpgradeMessage(TAG, fromHex("11".repeat(32)), 2n, 1000),
    executeUpgradeMessage(TAG, fromHex("11".repeat(32)), 1_700_000_000n, 3n, 1000),
    deployVaultMessage(
      new Uint8Array(32).fill(1),
      vecArg([addressArg(token)]),
      4n,
      1000,
    ),
  ]) {
    const proof = signFleetProof({
      level: "Dsa65",
      mlDsaSecretKey: ml65.secretKey,
      ed25519SecretKey: edSeed,
      contractAddress: vault,
      networkPassphrase: NETWORK_PASSPHRASE,
      message,
      nonce: 0n,
      expiryLedger: 1000,
    });
    assertString(proof.type, "scvMap", "fleet RootProof is an ScVal map");
  }

  const uploadOp = Operation.uploadContractWasm({
    wasm: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]),
    auth: [],
  });
  assert(uploadOp.toXdr("hex").length > 0, "uploadContractWasm builds XDR");
  const createOp = Operation.createCustomContract({
    address: Address.fromString(operator.publicKey()),
    wasmHash: fromHex("11".repeat(32)),
    constructorArgs: [addressArg(token)],
    salt: randomBytes(32),
    auth: [],
  });
  assert(createOp.toXdr("hex").length > 0, "createCustomContract builds XDR");

  const vaultCtorArgs = vecArg([
    mlDsaPublicKey("Dsa65", ml65.publicKey),
    classicalKey("Ed25519", operator.rawPublicKey()),
    addressArg(token),
    i128Arg(50_000_000n),
    i128Arg(20_000_000n),
    stringArg(TAG),
  ]);
  assertString(vaultCtorArgs.type, "scvVec", "vault constructor args ScVal vec");
  assert(
    Array.isArray(vaultCtorArgs.value) && vaultCtorArgs.value.length === 6,
    "vault constructor args length matches __constructor order",
  );

  const executableTagKey = xdr.ScVal.scvExecutableTag(TAG);
  assertString(executableTagKey.type, "scvExecutableTag", "executable ref storage key ScVal");
  // DataKey::Session(Address) per contracts/aegis-vault/src/types.rs:106.
  const sessionStorageKeyCheck = xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("Session"),
    addressArg(worker.publicKey()),
  ]);
  assertString(sessionStorageKeyCheck.type, "scvVec", "session storage key ScVal");
  const accountLedgerKey = xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({ accountId: operator.xdrPublicKey() }),
  );
  assertString(accountLedgerKey.type, "account", "account ledger key");
  assertString(rpc.Durability.Persistent, "persistent", "rpc Durability.Persistent");
  const archivalKey = xdr.LedgerKey.configSetting(
    new xdr.LedgerKeyConfigSetting({
      configSettingId: xdr.ConfigSettingId.configSettingStateArchival,
    }),
  );
  assertString(archivalKey.type, "configSetting", "state archival config setting ledger key");
  const archivalSettings = new xdr.StateArchivalSettings({
    maxEntryTtl: 3_110_400,
    minTemporaryTtl: 1_000,
    minPersistentTtl: 2_073_600,
    persistentRentRateDenominator: 1n,
    tempRentRateDenominator: 1n,
    maxEntriesToArchive: 1,
    liveSorobanStateSizeWindowSampleSize: 1,
    liveSorobanStateSizeWindowSamplePeriod: 1,
    evictionScanSize: 1,
    startingEvictionScanLevel: 1,
  });
  const archivalConfigEntry =
    xdr.ConfigSettingEntry.configSettingStateArchival(archivalSettings);
  const archivalEntryData =
    xdr.LedgerEntryData.configSetting(archivalConfigEntry);
  assertString(archivalEntryData.type, "configSetting", "config setting ledger entry data type");
  assertString(
    archivalEntryData.configSetting.type,
    "configSettingStateArchival",
    "state archival config setting entry type",
  );
  assert(
    archivalEntryData.configSetting.stateArchivalSettings.maxEntryTtl === 3_110_400,
    "state archival maxEntryTtl property access",
  );

  assert(
    leadingContractErrorCode("HostError: Error(Contract, #22)\n\nEvent log") === 22,
    "leading contract error code parsing",
  );
  assert(
    leadingContractErrorCode("Event log\nHostError: Error(Contract, #22)") === null,
    "leading contract error parser ignores non-leading matches",
  );

  const attachedMode = decodeExecutableMode(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("Attached"), xdr.ScVal.scvString(TAG)]),
  );
  assertString(attachedMode.variant, "Attached", "attached executable mode variant");
  assertString(attachedMode.tag, TAG, "attached executable mode tag");
  const pinnedMode = decodeExecutableMode(
    xdr.ScVal.scvVec([
      xdr.ScVal.scvSymbol("Pinned"),
      xdr.ScVal.scvBytes(new Uint8Array(32).fill(0xab)),
    ]),
  );
  assertString(pinnedMode.variant, "Pinned", "pinned executable mode variant");
  assertString(pinnedMode.wasmHash, "ab".repeat(32), "pinned executable mode hash");
  assertString(
    decodeWasmHash(xdr.ScVal.scvBytes(new Uint8Array(32).fill(0xcd)), "self-check"),
    "cd".repeat(32),
    "wasm hash decoding",
  );
  assertString(decodeContractAddress(new Address(vault).toScVal()), vault, "contract address decoding");

  const settlement = decodeSettlement(
    selfCheckMap([
      ["merchant", addressArg(merchant)],
      ["invoice_id", u64Arg(1n)],
      ["token", addressArg(token)],
      ["amount", i128Arg(10_000_000n)],
      ["paid_at", u64Arg(1_700_000_000n)],
      ["spent_after", i128Arg(10_000_000n)],
      ["budget", i128Arg(50_000_000n)],
      ["destination", stringArg(muxed)],
    ]),
  );
  assertString(settlement.merchant, merchant, "decoded settlement merchant");
  assertBigInt(settlement.amount, 10_000_000n, "decoded settlement amount");
  assert(typeof settlement.amount === "bigint", "decoded settlement amount is bigint");
  assert(typeof settlement.spentAfter === "bigint", "decoded settlement spentAfter is bigint");

  const receipt = decodeReceipt(
    selfCheckMap([
      ["invoice_id", u64Arg(1n)],
      ["token", addressArg(token)],
      ["amount", i128Arg(10_000_000n)],
      ["first_seen_at", u64Arg(1_700_000_000n)],
    ]),
  );
  assertBigInt(receipt.amount, 10_000_000n, "decoded receipt amount");
  assert(typeof receipt.amount === "bigint", "decoded receipt amount is bigint");

  const state = decodeVaultState(
    selfCheckMap([
      ["token", addressArg(token)],
      ["budget", i128Arg(50_000_000n)],
      ["spent", i128Arg(10_000_000n)],
      ["high_value_threshold", i128Arg(20_000_000n)],
      ["root_level", xdr.ScVal.scvU32(1)],
      ["ledger_sequence", xdr.ScVal.scvU32(123)],
      ["ledger_timestamp", u64Arg(1_700_000_000n)],
    ]),
  );
  assertBigInt(state.budget, 50_000_000n, "decoded vault budget");
  assert(typeof state.budget === "bigint" && typeof state.spent === "bigint", "decoded vault amounts are bigint");
  assert(state.rootLevel === 1, "decoded vault root level");

  const sessionView = decodeSessionView(
    selfCheckMap([
      [
        "session",
        selfCheckMap([
          ["delegate", addressArg(worker.publicKey())],
          ["per_tx_cap", i128Arg(15_000_000n)],
          ["epoch_limit", i128Arg(30_000_000n)],
          ["window_start", u64Arg(1_700_000_000n)],
          ["window_spent", i128Arg(0n)],
          ["allowed_tokens", vecArg([addressArg(token)])],
          ["allowed_destinations", vecArg([addressArg(merchant)])],
          ["expiry_ledger", u32Arg(1000)],
          ["frozen", xdr.ScVal.scvBool(true)],
          ["revoked", xdr.ScVal.scvBool(false)],
        ]),
      ],
      ["window_remaining", i128Arg(30_000_000n)],
      ["is_active", xdr.ScVal.scvBool(false)],
    ]),
  );
  assert(sessionView.session.frozen === true, "decoded session frozen flag");
  assert(sessionView.isActive === false, "decoded session active flag");
  assert(
    typeof sessionView.windowRemaining === "bigint" &&
      typeof sessionView.session.perTxCap === "bigint",
    "decoded session amounts are bigint",
  );

  const txData = new xdr.SorobanTransactionData({
    ext: xdr.SorobanTransactionDataExt.v0(),
    resources: new xdr.SorobanResources({
      footprint: new xdr.LedgerFootprint({ readOnly: [], readWrite: [] }),
      instructions: 123456,
      diskReadBytes: 500,
      writeBytes: 300,
    }),
    resourceFee: 8989n,
  });
  const metrics = simulationMetrics({
    transactionData: { build: () => txData },
    minResourceFee: "12345",
  });
  assert(metrics.cpuInstructions === 123456, "simulation metrics instructions property");
  assert(metrics.readBytes === 500, "simulation metrics diskReadBytes property");
  assert(metrics.writeBytes === 300, "simulation metrics writeBytes property");
  assertString(metrics.minResourceFeeStroops, "12345", "simulation metrics minResourceFee");

  const txResult = new xdr.TransactionResult({
    feeCharged: 54321n,
    result: xdr.TransactionResultResult.txSuccess([]),
    ext: xdr.TransactionResultExt.v0(),
  });
  assertString(extractFeeCharged(txResult), "54321", "resultXdr.feeCharged property");

  let invalidMetricThrew = false;
  try {
    simulationMetrics({
      transactionData: {
        build: () => ({
          resources: { instructions: -1, diskReadBytes: 0, writeBytes: 0 },
        }),
      },
      minResourceFee: "1",
    });
  } catch {
    invalidMetricThrew = true;
  }
  assert(invalidMetricThrew, "simulationMetrics rejects invalid metric values");
  let invalidFeeThrew = false;
  try {
    extractFeeCharged({ feeCharged: "not-a-number" });
  } catch {
    invalidFeeThrew = true;
  }
  assert(invalidFeeThrew, "extractFeeCharged rejects invalid fee values");

  console.log(
    "PASS offline self-check: SDK calls, XDR shapes, metrics and decoders verified",
  );
}

async function main() {
  console.log("AegisPQ Testnet proof run");
  // Construct the RPC client inside main so malformed AEGISPQ_RPC_URL values
  // are caught by the redacting top-level error handler below.
  server = new rpc.Server(rpcUrl, { allowHttp: rpcUrl.startsWith("http://") });

  const versionInfo = await fetchVersionInfo();
  console.log(
    `PASS protocol 30 verified on ${publicRpcOrigin} (core ${versionInfo.captiveCoreVersion ?? versionInfo.captive_core_version ?? "unknown"})`,
  );
  const networkInfo = await server.getNetwork();
  assertString(
    networkInfo.passphrase,
    Networks.TESTNET,
    "Soroban RPC network passphrase is Stellar Testnet",
  );
  console.log("PASS RPC network passphrase matches Stellar Testnet");

  source = loadSourceKeypair();
  if (!(await accountExistsOnLedger(source.publicKey()))) {
    console.log("source account not on ledger; funding via friendbot");
    await fundWithFriendbot(source, "source");
  }
  sdkClient = new SorobanClient(networkConfig("testnet", rpcUrl), source);
  sourceSigners = { [source.publicKey()]: source };

  root65 = keygen("Dsa65");
  root65Key = root65;
  root44 = keygen("Dsa44");
  root87 = keygen("Dsa87");
  cosigner = Keypair.random();
  const workerA = Keypair.random();
  const workerB = Keypair.random();
  console.log(`source ${source.publicKey()}`);
  console.log(`worker A ${workerA.publicKey()}`);
  console.log(`worker B ${workerB.publicKey()}`);

  await fundWithFriendbot(workerA, "worker A");
  await sleep(1000);
  await fundWithFriendbot(workerB, "worker B");
  assert(await accountExistsOnLedger(workerA.publicKey()), "worker A funded on testnet");
  assert(await accountExistsOnLedger(workerB.publicKey()), "worker B funded on testnet");
  console.log("PASS worker A and worker B funded");

  const wasmFiles = {
    vault: resolve(ROOT, INSTALL_WASM_DIR, "aegis_vault.wasm"),
    merchant: resolve(ROOT, INSTALL_WASM_DIR, "aegis_merchant.wasm"),
    fleet: resolve(ROOT, INSTALL_WASM_DIR, "aegis_fleet.wasm"),
  };
  for (const [name, path] of Object.entries(wasmFiles)) {
    if (!existsSync(path)) {
      throw new Error(
        `missing ${name} wasm at ${path}; build the contracts with stellar contract build first`,
      );
    }
  }

  const vaultUpload = await uploadWasm({
    name: "aegis_vault.wasm",
    path: wasmFiles.vault,
    label: "upload aegis_vault.wasm",
  });
  const merchantUpload = await uploadWasm({
    name: "aegis_merchant.wasm",
    path: wasmFiles.merchant,
    label: "upload aegis_merchant.wasm",
  });
  const fleetUpload = await uploadWasm({
    name: "aegis_fleet.wasm",
    path: wasmFiles.fleet,
    label: "upload aegis_fleet.wasm",
  });
  const vaultWasmHash = vaultUpload.returnedHash;
  const merchantWasmHash = merchantUpload.returnedHash;
  const fleetWasmHash = fleetUpload.returnedHash;
  console.log(`vault wasm hash ${vaultWasmHash}`);
  console.log(`merchant wasm hash ${merchantWasmHash}`);
  console.log(`fleet wasm hash ${fleetWasmHash}`);

  xlmSac = Asset.native().contractId(NETWORK_PASSPHRASE);
  console.log(`native XLM SAC ${xlmSac}`);

  const merchantDeployment = await deployCustomContract({
    wasmHash: merchantWasmHash,
    // contracts/aegis-merchant/src/lib.rs::__constructor (line 99): (admin, token).
    constructorArgs: [
      addressArg(source.publicKey()),
      addressArg(xlmSac),
    ],
    label: "deploy aegis-merchant",
  });
  const merchantId = merchantDeployment.contractId;
  console.log(`aegis-merchant ${merchantId}`);

  const FLEET_TIMELOCK_SECS = 5n;
  const fleetDeployment = await deployCustomContract({
    wasmHash: fleetWasmHash,
    // contracts/aegis-fleet/src/lib.rs::__constructor:
    // (root_key, classical_key, timelock_secs, vault_tag).
    constructorArgs: [
      mlDsaPublicKey("Dsa65", root65.publicKey),
      classicalKey("Ed25519", cosigner.rawPublicKey()),
      u64Arg(FLEET_TIMELOCK_SECS),
      stringArg(TAG),
    ],
    label: "deploy aegis-fleet",
  });
  fleetId = fleetDeployment.contractId;
  console.log(`aegis-fleet ${fleetId}`);

  const regAuth = await nextFleetAuth();
  const registerCall = {
    vault: fleetId,
    fn: "register_executable",
    args: [
      signFleetProof({
        level: "Dsa65",
        mlDsaSecretKey: root65.secretKey,
        ed25519SecretKey: cosigner.rawSecretKey(),
        contractAddress: fleetId,
        networkPassphrase: NETWORK_PASSPHRASE,
        message: registerExecutableMessage(
          TAG,
          fromHex(vaultWasmHash),
          regAuth.nonce,
          regAuth.expiryLedger,
        ),
        nonce: regAuth.nonce,
        expiryLedger: regAuth.expiryLedger,
      }),
      stringArg(TAG),
      xdr.ScVal.scvBytes(fromHex(vaultWasmHash)),
    ],
  };
  await submitContractCall({
    call: registerCall,
    label: `register_executable ${TAG}`,
  });

  const vault1Deployment = await deployVaultFromFleet({
    label: "deploy aegis-vault v1 from fleet ExternalRef",
    level: "Dsa65",
    rootKey: root65Key,
  });
  const vault1Id = vault1Deployment.vaultId;
  console.log(`aegis-vault-v1 ${vault1Id}`);

  const vault2Deployment = await deployVaultFromFleet({
    label: "deploy aegis-vault v2 from fleet ExternalRef",
    level: "Dsa65",
    rootKey: root65Key,
  });
  const vault2Id = vault2Deployment.vaultId;
  console.log(`aegis-vault-v2 ${vault2Id}`);

  const fundCall = {
    vault: xlmSac,
    fn: "transfer",
    args: [
      addressArg(source.publicKey()),
      addressArg(vault1Id),
      i128Arg(40_000_000n),
    ],
  };
  await submitAccountCall({
    call: fundCall,
    keypair: source,
    label: "fund vault v1 via native XLM SAC",
  });
  const vaultBalanceAfterFunding = await readContract({
    vault: xlmSac,
    fn: "balance",
    args: [addressArg(vault1Id)],
  });
  assertBigInt(
    scValToNative(vaultBalanceAfterFunding),
    40_000_000n,
    "vault v1 SAC balance after funding",
  );

  const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
  await submitRootCall({
    call: approveCall({
      vault: vault1Id,
      merchant: merchantId,
      invoiceId: 1n,
      token: xlmSac,
      amount: 10_000_000n,
      deadline,
      agents: [workerA.publicKey(), workerB.publicKey()],
    }),
    level: "Dsa65",
    rootKey: root65Key,
    label: "approve invoice 1 on vault v1",
  });

  const latestForSessions = await sdkClient.latestLedger();
  const sessionExpiry = latestForSessions + 10_000;
  await submitRootCall({
    call: registerSessionCall({
      vault: vault1Id,
      delegate: workerA.publicKey(),
      perTxCap: 15_000_000n,
      epochLimit: 30_000_000n,
      allowedTokens: [xlmSac],
      allowedDestinations: [merchantId],
      expiryLedger: sessionExpiry,
    }),
    level: "Dsa65",
    rootKey: root65Key,
    label: "register session for worker A",
  });
  await submitRootCall({
    call: registerSessionCall({
      vault: vault1Id,
      delegate: workerB.publicKey(),
      perTxCap: 15_000_000n,
      epochLimit: 30_000_000n,
      allowedTokens: [xlmSac],
      allowedDestinations: [merchantId],
      expiryLedger: sessionExpiry,
    }),
    level: "Dsa65",
    rootKey: root65Key,
    label: "register session for worker B",
  });

  const muxedInvoice1Destination = encodeMuxedContract(merchantId, 1n);
  const workerASettleCall = settleCall({
    vault: vault1Id,
    worker: workerA.publicKey(),
    merchant: muxedInvoice1Destination,
    invoiceId: 1n,
    amount: 10_000_000n,
  });
  const workerASettlementResult = await submitAccountCall({
    call: workerASettleCall,
    keypair: workerA,
    label: "worker A settles invoice 1",
  });
  if (!workerASettlementResult.returnValue) {
    throw new Error("worker A settlement returned no value");
  }
  const settlement = decodeSettlement(workerASettlementResult.returnValue);
  assertString(settlement.merchant, merchantId, "settlement merchant");
  assertBigInt(settlement.invoiceId, 1n, "settlement invoiceId");
  assertString(settlement.token, xlmSac, "settlement token");
  assertBigInt(settlement.amount, 10_000_000n, "settlement amount");
  assertBigInt(settlement.spentAfter, 10_000_000n, "settlement spentAfter");
  assertBigInt(settlement.budget, 50_000_000n, "settlement budget");
  assertString(
    settlement.destination,
    muxedInvoice1Destination,
    "settlement muxed destination",
  );

  const stateAfterSettlementValue = await readContract(
    readCall({ vault: vault1Id, fn: "get_state" }),
  );
  const stateAfterSettlement = decodeVaultState(stateAfterSettlementValue);
  assertString(stateAfterSettlement.token, xlmSac, "vault state token");
  assertBigInt(stateAfterSettlement.budget, 50_000_000n, "vault state budget");
  assertBigInt(stateAfterSettlement.spent, 10_000_000n, "vault state spent");
  assertBigInt(
    stateAfterSettlement.highValueThreshold,
    20_000_000n,
    "vault state high-value threshold",
  );
  assert(stateAfterSettlement.rootLevel === 1, "vault root level is Dsa65 (1)");

  const merchantBalanceAfterSettlementValue = await readContract(
    merchantBalanceCall({ merchant: merchantId, token: xlmSac }),
  );
  const merchantBalanceAfterSettlement = scValToNative(merchantBalanceAfterSettlementValue);
  assertBigInt(
    merchantBalanceAfterSettlement,
    10_000_000n,
    "merchant balance after worker A settlement",
  );

  const vaultBalanceAfterSettlement = await readContract({
    vault: xlmSac,
    fn: "balance",
    args: [addressArg(vault1Id)],
  });
  assertBigInt(
    scValToNative(vaultBalanceAfterSettlement),
    30_000_000n,
    "vault v1 SAC balance after one debit",
  );

  const receiptValue = await readContract(
    merchantReceiptCall({ merchant: merchantId, vault: vault1Id, invoiceId: 1n }),
  );
  if (!receiptValue || receiptValue.type === "scvVoid") {
    throw new Error("merchant receipt for invoice 1 is missing");
  }
  const receipt = decodeReceipt(receiptValue);
  assertBigInt(receipt.invoiceId, 1n, "merchant receipt invoiceId");
  assertString(receipt.token, xlmSac, "merchant receipt token");
  assertBigInt(receipt.amount, 10_000_000n, "merchant receipt amount");

  // Worker B retries the same invoice. This is a simulation only: the chain
  // must refuse it with AlreadyPaid (contract error 22; contracts/aegis-vault/
  // src/error.rs line 57) before any fee is paid.
  const workerBSettleCall = settleCall({
    vault: vault1Id,
    worker: workerB.publicKey(),
    merchant: muxedInvoice1Destination,
    invoiceId: 1n,
    amount: 10_000_000n,
  });
  const latestForWorkerB = await sdkClient.latestLedger();
  const workerBAuth = await signAccountAuthorization({
    call: workerBSettleCall,
    keypair: workerB,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: latestForWorkerB + 1000,
  });
  const workerBDuplicateTx = await buildBaseTx(
    workerB,
    invokeOperation(workerBSettleCall, [workerBAuth]),
  );
  const workerBDuplicateSimulation = await server.simulateTransaction(workerBDuplicateTx);
  if (!rpc.Api.isSimulationError(workerBDuplicateSimulation)) {
    throw new Error("worker B duplicate settlement simulation unexpectedly succeeded");
  }
  const workerBDuplicateError = workerBDuplicateSimulation.error;
  assertLeadingContractError(
    workerBDuplicateError,
    22,
    "AlreadyPaid",
    "worker B duplicate invoice 1",
  );
  console.log(`PASS worker B duplicate simulation rejected with AlreadyPaid (#22)`);

  const stateAfterDuplicateValue = await readContract(
    readCall({ vault: vault1Id, fn: "get_state" }),
  );
  const stateAfterDuplicate = decodeVaultState(stateAfterDuplicateValue);
  assertBigInt(stateAfterDuplicate.spent, 10_000_000n, "spent unchanged after duplicate");
  const merchantBalanceAfterDuplicateValue = await readContract(
    merchantBalanceCall({ merchant: merchantId, token: xlmSac }),
  );
  const merchantBalanceAfterDuplicate = scValToNative(merchantBalanceAfterDuplicateValue);
  assertBigInt(
    merchantBalanceAfterDuplicate,
    10_000_000n,
    "merchant balance unchanged after duplicate",
  );

  // CAP-84 muxed deposit router.
  const muxedDestination42 = encodeMuxedContract(vault1Id, 42n);
  const depositCall = depositMuxedCall({
    vault: vault1Id,
    from: source.publicKey(),
    to: muxedDestination42,
    token: xlmSac,
    amount: 5_000_000n,
  });
  const depositResult = await submitContractCall({
    call: depositCall,
    label: "deposit_muxed 5000000 stroops into vault v1 id 42",
  });
  const muxed42Value = await readContract(
    muxedBalanceCall({ vault: vault1Id, address: vault1Id, id: 42n }),
  );
  const muxed0Value = await readContract(
    muxedBalanceCall({ vault: vault1Id, address: vault1Id, id: 0n }),
  );
  const muxed42 = scValToNative(muxed42Value);
  const muxed0 = scValToNative(muxed0Value);
  assertBigInt(muxed42, 5_000_000n, "muxed balance id 42");
  assertBigInt(muxed0, 0n, "muxed balance id 0 stays zero");

  // Approve an unpaid invoice for worker B before freezing so the post-freeze
  // simulation exercises SessionFrozen (#15) rather than AlreadyPaid (#22).
  // Contract: contracts/aegis-vault/src/lib.rs::settle_invoice calls
  // load_active_session (lines 437-445) before apply_settlement; error codes are
  // in contracts/aegis-vault/src/error.rs (SessionFrozen = 15 line 43,
  // AlreadyPaid = 22 line 57).
  await submitRootCall({
    call: approveCall({
      vault: vault1Id,
      merchant: merchantId,
      invoiceId: 3n,
      token: xlmSac,
      amount: 10_000_000n,
      deadline,
      agents: [workerB.publicKey()],
    }),
    level: "Dsa65",
    rootKey: root65Key,
    label: "approve invoice 3 for worker B post-freeze proof",
  });

  // Same-ledger session freeze.
  const freezeResult = await submitRootCall({
    call: freezeSessionCall({
      vault: vault1Id,
      delegate: workerB.publicKey(),
      frozen: true,
    }),
    level: "Dsa65",
    rootKey: root65Key,
    label: "freeze worker B session",
  });
  const sessionBValue = await readContract(
    getSessionCall({ vault: vault1Id, delegate: workerB.publicKey() }),
  );
  const sessionBView = decodeSessionView(sessionBValue);
  assert(
    sessionBView.session.frozen === true,
    "worker B session is frozen after freeze_session",
  );
  assert(sessionBView.isActive === false, "worker B session is inactive once frozen");

  // Prove the freeze write happened in the same ledger as the freeze
  // transaction, and that the frozen session is rejected on the next attempt.
  // DataKey::Session(Address) is encoded as ScVal::Vec([Symbol("Session"), Address])
  // (contracts/aegis-vault/src/types.rs::DataKey, line 106).
  const sessionStorageKey = xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("Session"),
    addressArg(workerB.publicKey()),
  ]);
  const sessionLedgerEntry = await server.getContractData(
    vault1Id,
    sessionStorageKey,
    rpc.Durability.Persistent,
  );
  const sessionLastModifiedLedgerSeq = nonNegativeInteger(
    sessionLedgerEntry.lastModifiedLedgerSeq,
    "worker B session lastModifiedLedgerSeq",
  );
  assert(
    sessionLastModifiedLedgerSeq === freezeResult.ledger,
    `worker B session entry was modified at ledger ${sessionLastModifiedLedgerSeq}, expected freeze ledger ${freezeResult.ledger}`,
  );
  const postFreezeLatest = await sdkClient.latestLedger();
  const workerBInvoice3Call = settleCall({
    vault: vault1Id,
    worker: workerB.publicKey(),
    merchant: encodeMuxedContract(merchantId, 3n),
    invoiceId: 3n,
    amount: 10_000_000n,
  });
  const postFreezeAuth = await signAccountAuthorization({
    call: workerBInvoice3Call,
    keypair: workerB,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: postFreezeLatest + 1000,
  });
  const postFreezeTx = await buildBaseTx(
    workerB,
    invokeOperation(workerBInvoice3Call, [postFreezeAuth]),
  );
  const postFreezeSimulation = await server.simulateTransaction(postFreezeTx);
  if (!rpc.Api.isSimulationError(postFreezeSimulation)) {
    throw new Error("post-freeze worker B simulation unexpectedly succeeded");
  }
  const postFreezeError = postFreezeSimulation.error;
  assertLeadingContractError(
    postFreezeError,
    15,
    "SessionFrozen",
    "post-freeze worker B unpaid invoice 3",
  );
  console.log("PASS worker B freeze recorded in the freeze ledger and unpaid invoice 3 rejected as SessionFrozen (#15)");

  // CAP-85 fleet control surface: deterministic TTL extension, vault v2 opt-out
  // detach, and live timelocked propose_upgrade -> TimelockNotElapsed -> execute_upgrade.
  //
  // Executable reference entries are persistent contract data keyed by the
  // protocol-defined ScVal::ExecutableTag(tag) (soroban-sdk executable_refs.rs).
  const executableRefKey = xdr.ScVal.scvExecutableTag(TAG);
  const executableRefBefore = await server.getContractData(
    fleetId,
    executableRefKey,
    rpc.Durability.Persistent,
  );
  const liveUntilBefore = nonNegativeInteger(
    executableRefBefore.liveUntilLedgerSeq,
    "executable ref liveUntilLedgerSeq before extension",
  );
  const latestLedgerBeforeExtend = nonNegativeInteger(
    (await server.getLatestLedger()).sequence,
    "latest ledger before executable ref TTL extension",
  );
  const archivalSettings = await readStateArchivalSettings();
  if (archivalSettings.maxEntryTtl <= 0) {
    throw new Error("Testnet stateArchival.maxEntryTtl is zero; cannot extend executable ref");
  }
  const remainingTtlBefore = liveUntilBefore - latestLedgerBeforeExtend;
  if (remainingTtlBefore <= 0) {
    throw new Error(
      `executable ref is already expired (liveUntil ${liveUntilBefore}, latest ledger ${latestLedgerBeforeExtend})`,
    );
  }
  const maxLiveUntil = latestLedgerBeforeExtend + archivalSettings.maxEntryTtl;
  if (liveUntilBefore > maxLiveUntil) {
    throw new Error(
      `executable ref liveUntil ${liveUntilBefore} exceeds current network maximum ${maxLiveUntil}; cannot extend`,
    );
  }
  const extendThreshold = remainingTtlBefore + 10;
  const extendTo = remainingTtlBefore + 10_000;
  if (extendThreshold <= 0 || extendTo < extendThreshold || extendTo > 0xffffffff) {
    throw new Error(
      `cannot derive valid TTL extension bounds (remaining ${remainingTtlBefore}, threshold ${extendThreshold}, extendTo ${extendTo})`,
    );
  }
  console.log(
    `PASS derived executable ref TTL extension: remaining ${remainingTtlBefore}, threshold ${extendThreshold}, extendTo ${extendTo}, maxEntryTtl ${archivalSettings.maxEntryTtl}`,
  );
  const extendAuth = await nextFleetAuth();
  const extendProof = signFleetProof({
    level: "Dsa65",
    mlDsaSecretKey: root65.secretKey,
    ed25519SecretKey: cosigner.rawSecretKey(),
    contractAddress: fleetId,
    networkPassphrase: NETWORK_PASSPHRASE,
    message: extendExecutableRefMessage(
      TAG,
      extendThreshold,
      extendTo,
      extendAuth.nonce,
      extendAuth.expiryLedger,
    ),
    nonce: extendAuth.nonce,
    expiryLedger: extendAuth.expiryLedger,
  });
  const extendResult = await submitContractCall({
    call: {
      vault: fleetId,
      fn: "extend_executable_ref_ttl",
      args: [
        extendProof,
        stringArg(TAG),
        u32Arg(extendThreshold),
        u32Arg(extendTo),
      ],
    },
    label: "extend fleet executable reference TTL",
  });
  const executableRefAfterEntry = await server.getContractData(
    fleetId,
    executableRefKey,
    rpc.Durability.Persistent,
  );
  const liveUntilAfter = nonNegativeInteger(
    executableRefAfterEntry.liveUntilLedgerSeq,
    "executable ref liveUntilLedgerSeq after extension",
  );
  assert(
    liveUntilAfter > liveUntilBefore,
    `executable ref TTL did not increase: before ${liveUntilBefore}, after ${liveUntilAfter}`,
  );
  const executableRefValue = await readContract({
    vault: fleetId,
    fn: "executable_ref",
    args: [stringArg(TAG)],
  });
  if (!executableRefValue || executableRefValue.type === "scvVoid") {
    throw new Error("fleet executable_ref returned none after registration");
  }
  const executableRefNative = scValToNative(executableRefValue);
  const executableRefHash = toHex(
    executableRefNative instanceof Uint8Array
      ? executableRefNative
      : new Uint8Array(executableRefNative),
  );
  assertString(executableRefHash, vaultWasmHash, "fleet executable_ref hash");

  const modeBeforeValue = await readContract(
    readCall({ vault: vault2Id, fn: "get_executable_mode" }),
  );
  const modeBefore = decodeExecutableMode(modeBeforeValue);
  assertString(modeBefore.variant, "Attached", "vault v2 executable mode before detach");
  assertString(modeBefore.tag, TAG, "vault v2 attached tag before detach");

  const detachResult = await submitRootCall({
    call: {
      vault: vault2Id,
      fn: "detach_to_pinned_wasm",
      args: [xdr.ScVal.scvBytes(fromHex(vaultWasmHash))],
    },
    level: "Dsa65",
    rootKey: root65Key,
    label: "detach vault v2 to pinned wasm",
  });
  const modeAfterValue = await readContract(
    readCall({ vault: vault2Id, fn: "get_executable_mode" }),
  );
  const modeAfter = decodeExecutableMode(modeAfterValue);
  assertString(modeAfter.variant, "Pinned", "vault v2 executable mode after detach");
  assertString(modeAfter.wasmHash, vaultWasmHash, "vault v2 pinned wasm hash");

  // Benchmark setup: deploy Dsa44 and Dsa87 vaults from the fleet and approve
  // invoice 2 for worker A so the Ed25519 row simulates a real settlement.
  const vault44Deployment = await deployVaultFromFleet({
    label: "deploy benchmark vault (Dsa44)",
    level: "Dsa44",
    rootKey: root44,
  });
  const vault44Id = vault44Deployment.vaultId;
  const vault87Deployment = await deployVaultFromFleet({
    label: "deploy benchmark vault (Dsa87)",
    level: "Dsa87",
    rootKey: root87,
  });
  const vault87Id = vault87Deployment.vaultId;
  console.log(`benchmark vaults Dsa44=${vault44Id} Dsa87=${vault87Id}`);

  const approve2Result = await submitRootCall({
    call: approveCall({
      vault: vault1Id,
      merchant: merchantId,
      invoiceId: 2n,
      token: xlmSac,
      amount: 10_000_000n,
      deadline,
      agents: [workerA.publicKey()],
    }),
    level: "Dsa65",
    rootKey: root65Key,
    label: "approve invoice 2 for Ed25519 benchmark simulation",
  });

  const benchLedger = await sdkClient.latestLedger();
  const benchExpiration = benchLedger + 1000;

  // Ed25519 (account auth) host metrics: simulate worker A settling invoice 2.
  const ed25519Pair = Keypair.random();
  const ed25519Message = Buffer.alloc(32, 5);
  const ed25519Signature = ed25519Pair.sign(ed25519Message);
  const ed25519SignMs = await measureSync(() => {
    ed25519Pair.sign(ed25519Message);
  });
  const ed25519VerifyMs = await measureSync(() => {
    if (!ed25519Pair.verify(ed25519Message, ed25519Signature)) {
      throw new Error("client Ed25519 verify failed");
    }
  });

  const workerAInvoice2Call = settleCall({
    vault: vault1Id,
    worker: workerA.publicKey(),
    merchant: encodeMuxedContract(merchantId, 2n),
    invoiceId: 2n,
    amount: 10_000_000n,
  });
  const workerAInvoice2Auth = await signAccountAuthorization({
    call: workerAInvoice2Call,
    keypair: workerA,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: benchExpiration,
  });
  const ed25519Metrics = (
    await simulateOperation({
      txSource: workerA,
      call: workerAInvoice2Call,
      auth: [workerAInvoice2Auth],
      signers: { [workerA.publicKey()]: workerA },
    })
  ).metrics;

  const benchmarkRows = [];
  benchmarkRows.push({
    label: "Ed25519 (account auth)",
    operation: "settle_invoice",
    pkBytes: 32,
    sigBytes: 64,
    hostCpuInstructions: ed25519Metrics.cpuInstructions,
    readBytes: ed25519Metrics.readBytes,
    writeBytes: ed25519Metrics.writeBytes,
    feeStroops: ed25519Metrics.minResourceFeeStroops,
    clientSignMs: ed25519SignMs,
    clientVerifyMs: ed25519VerifyMs,
  });

  // Lighter Ed25519 source-account state write baseline (deposit_muxed)
  const muxBenchCall = depositMuxedCall({
    vault: vault1Id,
    from: source.publicKey(),
    to: encodeMuxedContract(vault1Id, 99n),
    token: xlmSac,
    amount: 1_000_000n,
  });
  const muxBenchMetrics = (
    await simulateOperation({
      txSource: source,
      call: muxBenchCall,
      signers: sourceSigners,
    })
  ).metrics;
  benchmarkRows.push({
    label: "Ed25519 (source deposit_muxed)",
    operation: "deposit_muxed",
    pkBytes: 32,
    sigBytes: 64,
    hostCpuInstructions: muxBenchMetrics.cpuInstructions,
    readBytes: muxBenchMetrics.readBytes,
    writeBytes: muxBenchMetrics.writeBytes,
    feeStroops: muxBenchMetrics.minResourceFeeStroops,
    clientSignMs: ed25519SignMs,
    clientVerifyMs: ed25519VerifyMs,
  });

  const rootBenchSpecs = [
    {
      level: "Dsa44",
      key: root44,
      vaultId: vault44Id,
      label: "ML-DSA-44 + Ed25519",
      display: "ML-DSA-44",
    },
    {
      level: "Dsa65",
      key: root65Key,
      vaultId: vault1Id,
      label: "ML-DSA-65 + Ed25519",
      display: "ML-DSA-65",
    },
    {
      level: "Dsa87",
      key: root87,
      vaultId: vault87Id,
      label: "ML-DSA-87 + Ed25519",
      display: "ML-DSA-87",
    },
  ];

  for (const spec of rootBenchSpecs) {
    const call = setBudgetCall(spec.vaultId);
    const auth = await signRootAuthorization({
      call,
      level: spec.level,
      mlDsaSecretKey: spec.key.secretKey,
      ed25519SecretKey: cosigner.rawSecretKey(),
      networkPassphrase: NETWORK_PASSPHRASE,
      expirationLedger: benchExpiration,
    });
    const hostMetrics = (
      await simulateOperation({
        txSource: source,
        call,
        auth: [auth],
        signers: sourceSigners,
      })
    ).metrics;

    const context = domainContext({
      networkId: networkId(NETWORK_PASSPHRASE),
      contractAddress: spec.vaultId,
    });
    const payload = new Uint8Array(32).fill(2);
    const message = authMessage(spec.level, payload);
    const signature = signMlDsa(
      spec.level,
      message,
      spec.key.secretKey,
      context,
    );
    const verifyMs = await measureSync(() => {
      if (!verifyMlDsa(spec.level, signature, message, spec.key.publicKey, context)) {
        throw new Error(`client ${spec.display} verify failed`);
      }
    });
    const signMs = await measureAsync(async () => {
      await signRootAuthorization({
        call,
        level: spec.level,
        mlDsaSecretKey: spec.key.secretKey,
        ed25519SecretKey: cosigner.rawSecretKey(),
        networkPassphrase: NETWORK_PASSPHRASE,
        expirationLedger: benchExpiration,
        nonce: 12n,
      });
    });

    benchmarkRows.push({
      label: spec.label,
      operation: "set_budget",
      pkBytes: spec.key.publicKey.length,
      sigBytes: MlDsaSizes[spec.level].signature,
      hostCpuInstructions: hostMetrics.cpuInstructions,
      readBytes: hostMetrics.readBytes,
      writeBytes: hostMetrics.writeBytes,
      feeStroops: hostMetrics.minResourceFeeStroops,
      clientSignMs: signMs,
      clientVerifyMs: verifyMs,
    });
  }

  console.log("PASS Protocol 30 benchmark simulations and client timings collected");

  // Exercise CAP-85 timelocked upgrade flow live on Testnet:
  // upload a v2 vault WASM (with an extra metadata custom section), propose_upgrade,
  // verify early execute_upgrade rejects with TimelockNotElapsed (#6), wait for
  // the 5s timelock, execute_upgrade, verify vault1 runs the upgraded ExternalRef
  // while detached vault2 remains Pinned to the original vaultWasmHash.
  const vaultUpgradeWasm = appendWasmCustomSection(
    readFileSync(wasmFiles.vault),
    "aegispq-v2",
    Buffer.from("v2"),
  );
  const vaultUpgradeUpload = await uploadWasmBytes({
    name: "aegis_vault_v2_upgrade.wasm",
    wasm: vaultUpgradeWasm,
    label: "upload aegis_vault_v2_upgrade.wasm",
    relativePath: `${INSTALL_WASM_DIR}/aegis_vault.wasm+custom(aegispq-v2)`,
  });
  const vaultUpgradeWasmHash = vaultUpgradeUpload.returnedHash;

  const proposeAuth = await nextFleetAuth();
  const proposeResult = await submitContractCall({
    call: {
      vault: fleetId,
      fn: "propose_upgrade",
      args: [
        signFleetProof({
          level: "Dsa65",
          mlDsaSecretKey: root65.secretKey,
          ed25519SecretKey: cosigner.rawSecretKey(),
          contractAddress: fleetId,
          networkPassphrase: NETWORK_PASSPHRASE,
          message: proposeUpgradeMessage(
            TAG,
            fromHex(vaultUpgradeWasmHash),
            proposeAuth.nonce,
            proposeAuth.expiryLedger,
          ),
          nonce: proposeAuth.nonce,
          expiryLedger: proposeAuth.expiryLedger,
        }),
        stringArg(TAG),
        xdr.ScVal.scvBytes(fromHex(vaultUpgradeWasmHash)),
      ],
    },
    label: "propose_upgrade aegis-vault-v1 -> v2 upgrade wasm",
  });
  const proposalVal = await readContract(readCall({ vault: fleetId, fn: "proposal" }));
  const proposalNative = scValToNative(proposalVal);
  const proposedAt = BigInt(proposalNative.proposed_at);

  const earlyExecAuth = await nextFleetAuth();
  const earlyExecCall = {
    vault: fleetId,
    fn: "execute_upgrade",
    args: [
      signFleetProof({
        level: "Dsa65",
        mlDsaSecretKey: root65.secretKey,
        ed25519SecretKey: cosigner.rawSecretKey(),
        contractAddress: fleetId,
        networkPassphrase: NETWORK_PASSPHRASE,
        message: executeUpgradeMessage(
          TAG,
          fromHex(vaultUpgradeWasmHash),
          proposedAt,
          earlyExecAuth.nonce,
          earlyExecAuth.expiryLedger,
        ),
        nonce: earlyExecAuth.nonce,
        expiryLedger: earlyExecAuth.expiryLedger,
      }),
    ],
  };
  let earlyExecuteError = null;
  const earlyExecTx = await buildBaseTx(source, invokeOperation(earlyExecCall, []));
  const earlyExecSim = await server.simulateTransaction(earlyExecTx);
  if (rpc.Api.isSimulationError(earlyExecSim)) {
    earlyExecuteError = earlyExecSim.error;
    assertLeadingContractError(
      earlyExecuteError,
      6,
      "TimelockNotElapsed",
      "early execute_upgrade before timelock",
    );
    console.log("PASS early execute_upgrade rejected with TimelockNotElapsed (#6)");
  } else {
    console.log("WARN early execute_upgrade simulation happened after timelock ledger closed");
  }

  // Wait until ledger timestamp clears proposedAt + FLEET_TIMELOCK_SECS.
  await sleep(Number(FLEET_TIMELOCK_SECS + 3n) * 1000);
  const execAuth = await nextFleetAuth();
  const executeResult = await submitContractCall({
    call: {
      vault: fleetId,
      fn: "execute_upgrade",
      args: [
        signFleetProof({
          level: "Dsa65",
          mlDsaSecretKey: root65.secretKey,
          ed25519SecretKey: cosigner.rawSecretKey(),
          contractAddress: fleetId,
          networkPassphrase: NETWORK_PASSPHRASE,
          message: executeUpgradeMessage(
            TAG,
            fromHex(vaultUpgradeWasmHash),
            proposedAt,
            execAuth.nonce,
            execAuth.expiryLedger,
          ),
          nonce: execAuth.nonce,
          expiryLedger: execAuth.expiryLedger,
        }),
      ],
    },
    label: "execute_upgrade aegis-vault-v1 after timelock",
  });
  const upgradedRefValue = await readContract({
    vault: fleetId,
    fn: "executable_ref",
    args: [stringArg(TAG)],
  });
  const upgradedRefNative = scValToNative(upgradedRefValue);
  const upgradedRefHash = toHex(
    upgradedRefNative instanceof Uint8Array
      ? upgradedRefNative
      : new Uint8Array(upgradedRefNative),
  );
  assertString(upgradedRefHash, vaultUpgradeWasmHash, "executable_ref updated after execute_upgrade");
  const vault1PostUpgradeState = decodeVaultState(
    await readContract(readCall({ vault: vault1Id, fn: "get_state" })),
  );
  assertBigInt(vault1PostUpgradeState.spent, 10_000_000n, "vault1 still functional under upgraded ExternalRef");
  const vault2ModeAfterUpgrade = decodeExecutableMode(
    await readContract(readCall({ vault: vault2Id, fn: "get_executable_mode" })),
  );
  assertString(vault2ModeAfterUpgrade.variant, "Pinned", "vault2 stays Pinned across fleet upgrade");
  assertString(vault2ModeAfterUpgrade.wasmHash, vaultWasmHash, "vault2 stays pinned to original v1 hash");
  console.log("PASS CAP-85 timelocked propose_upgrade -> execute_upgrade verified live on Testnet");

  for (const row of benchmarkRows) {
    assert(typeof row.label === "string" && row.label.length > 0, "benchmark row label");
    nonNegativeInteger(row.pkBytes, `${row.label} pkBytes`);
    nonNegativeInteger(row.sigBytes, `${row.label} sigBytes`);
    nonNegativeInteger(row.hostCpuInstructions, `${row.label} hostCpuInstructions`);
    nonNegativeInteger(row.readBytes, `${row.label} readBytes`);
    nonNegativeInteger(row.writeBytes, `${row.label} writeBytes`);
    numericString(row.feeStroops, `${row.label} feeStroops`);
    nonNegativeFiniteNumber(row.clientSignMs, `${row.label} clientSignMs`);
    nonNegativeFiniteNumber(row.clientVerifyMs, `${row.label} clientVerifyMs`);
  }

  const finishedAt = new Date().toISOString();
  const invariantsVerified = {
    protocolVersion30: versionInfo.protocolVersion === 30,
    wasmHashesMatchLocalSha256:
      vaultUpload.returnedHash === vaultUpload.localHash &&
      merchantUpload.returnedHash === merchantUpload.localHash &&
      fleetUpload.returnedHash === fleetUpload.localHash,
    verticalSliceOneInvoiceTwoWorkersOneDebit:
      settlement.amount === 10_000_000n &&
      stateAfterDuplicate.spent === 10_000_000n &&
      merchantBalanceAfterDuplicate === 10_000_000n,
    duplicateWorkerBRejectedAlreadyPaid22:
      leadingContractErrorCode(workerBDuplicateError) === 22,
    merchantBalanceEqualVaultSpent:
      merchantBalanceAfterDuplicate === stateAfterDuplicate.spent,
    muxedDepositRoutedToId42: muxed42 === 5_000_000n,
    muxedIdZeroUncredited: muxed0 === 0n,
    workerBSessionFrozenSameLedger:
      sessionLastModifiedLedgerSeq === freezeResult.ledger &&
      sessionBView.session.frozen === true &&
      sessionBView.isActive === false &&
      leadingContractErrorCode(postFreezeError) === 15,
    fleetExecutableRefTtlExtended:
      liveUntilAfter > liveUntilBefore && executableRefHash === vaultWasmHash,
    vault2DetachedToPinnedWasm:
      modeAfter.variant === "Pinned" && modeAfter.wasmHash === vaultWasmHash,
    fleetUpgradeProposedAndExecutedAfterTimelock:
      upgradedRefHash === vaultUpgradeWasmHash &&
      vault2ModeAfterUpgrade.variant === "Pinned" &&
      vault2ModeAfterUpgrade.wasmHash === vaultWasmHash,
  };
  assert(
    Object.values(invariantsVerified).every(Boolean),
    "all recorded invariants must evaluate to true",
  );

  const proof = {
    status: "testnet_verified",
    network: "testnet",
    generatedAt: finishedAt,
    protocolVersion: 30,
    deployerPublicKey: source.publicKey(),
    rpcOrigin: publicRpcOrigin,
    contracts: {
      "aegis-fleet": {
        contractId: fleetId,
        wasmHash: fleetWasmHash,
        label: "AegisPQ fleet manager (CAP-85 executable references)",
        note: `root Dsa65 + Ed25519, vault tag ${TAG}`,
      },
      "aegis-merchant": {
        contractId: merchantId,
        wasmHash: merchantWasmHash,
        label: "AegisPQ merchant receiver",
        note: "native XLM SAC receipt book",
      },
      "aegis-vault-v1": {
        contractId: vault1Id,
        wasmHash: vaultWasmHash,
        label: "aegis-vault v1",
        note: "deployed by aegis-fleet via CAP-85 ExternalRef; root Dsa65 + Ed25519",
      },
      "aegis-vault-v2": {
        contractId: vault2Id,
        wasmHash: vaultWasmHash,
        label: "aegis-vault v2 (opt-out pinned)",
        note: "detached from fleet tag to pinned wasm",
      },
      "xlm-sac": {
        contractId: xlmSac,
        label: "native XLM Stellar Asset Contract",
        note: "Asset.native().contractId(TESTNET)",
      },
    },
    transactions,
    feeSemantics: "feeStroops in transactions records resultXdr.feeCharged (base inclusion fee plus actual non-refunded resource fee charged at ledger close); minResourceFeeStroops records simulateTransaction.minResourceFee (pre-refund resource fee upper bound, excluding inclusion fee), so feeCharged can be lower than minResourceFee when unused simulated write/rent budget is refunded.",
    invariantsVerified,
    evidence: {
      wasmUploads: {
        "aegis-vault": {
          path: vaultUpload.relativePath,
          wasmHash: vaultWasmHash,
          localSha256: vaultUpload.localHash,
          chainReturnedHash: vaultUpload.returnedHash,
          txHash: vaultUpload.result.hash,
          ledger: vaultUpload.result.ledger,
          feeStroops: vaultUpload.result.feeCharged,
        },
        "aegis-merchant": {
          path: merchantUpload.relativePath,
          wasmHash: merchantWasmHash,
          localSha256: merchantUpload.localHash,
          chainReturnedHash: merchantUpload.returnedHash,
          txHash: merchantUpload.result.hash,
          ledger: merchantUpload.result.ledger,
          feeStroops: merchantUpload.result.feeCharged,
        },
        "aegis-fleet": {
          path: fleetUpload.relativePath,
          wasmHash: fleetWasmHash,
          localSha256: fleetUpload.localHash,
          chainReturnedHash: fleetUpload.returnedHash,
          txHash: fleetUpload.result.hash,
          ledger: fleetUpload.result.ledger,
          feeStroops: fleetUpload.result.feeCharged,
        },
      },
      benchmarkVaults: {
        "ml-dsa-44": {
          contractId: vault44Id,
          wasmHash: vaultWasmHash,
          rootLevel: "Dsa44",
        },
        "ml-dsa-65": {
          contractId: vault1Id,
          wasmHash: vaultWasmHash,
          rootLevel: "Dsa65",
        },
        "ml-dsa-87": {
          contractId: vault87Id,
          wasmHash: vaultWasmHash,
          rootLevel: "Dsa87",
        },
      },
      workers: {
        workerA: workerA.publicKey(),
        workerB: workerB.publicKey(),
      },
      verticalSlice: {
        vault: vault1Id,
        merchant: merchantId,
        invoiceId: "1",
        amountStroops: "10000000",
        muxedDestination: muxedInvoice1Destination,
        workerATxHash: workerASettlementResult.hash,
        workerALedger: workerASettlementResult.ledger,
        workerAFeeStroops: workerASettlementResult.feeCharged,
        settlement: {
          merchant: settlement.merchant,
          invoiceId: settlement.invoiceId.toString(),
          token: settlement.token,
          amount: settlement.amount.toString(),
          paidAt: settlement.paidAt.toString(),
          spentAfter: settlement.spentAfter.toString(),
          budget: settlement.budget.toString(),
          destination: settlement.destination,
        },
        workerBSimulation: {
          worker: workerB.publicKey(),
          invoiceId: "1",
          amountStroops: "10000000",
          error: workerBDuplicateError,
          matchedContractError: "HostError: Error(Contract, #22)",
          expectedErrorName: "AlreadyPaid",
        },
        vaultStateAfterDuplicate: {
          token: stateAfterDuplicate.token,
          budget: stateAfterDuplicate.budget.toString(),
          spent: stateAfterDuplicate.spent.toString(),
          highValueThreshold: stateAfterDuplicate.highValueThreshold.toString(),
          rootLevel: stateAfterDuplicate.rootLevel,
          ledgerSequence: stateAfterDuplicate.ledgerSequence,
          ledgerTimestamp: stateAfterDuplicate.ledgerTimestamp.toString(),
        },
        merchantBalanceAfterDuplicate: merchantBalanceAfterDuplicate.toString(),
        merchantReceipt: {
          invoiceId: receipt.invoiceId.toString(),
          token: receipt.token,
          amount: receipt.amount.toString(),
          firstSeenAt: receipt.firstSeenAt.toString(),
        },
      },
      muxedDeposit: {
        txHash: depositResult.hash,
        ledger: depositResult.ledger,
        id: "42",
        amountStroops: "5000000",
        muxedBalanceId42: muxed42.toString(),
        muxedBalanceId0: muxed0.toString(),
      },
      sessionFreeze: {
        txHash: freezeResult.hash,
        ledger: freezeResult.ledger,
        delegate: workerB.publicKey(),
        frozen: sessionBView.session.frozen,
        isActive: sessionBView.isActive,
        sessionEntryLastModifiedLedgerSeq: sessionLastModifiedLedgerSeq,
        postFreezeInvoiceId: "3",
        postFreezeSimulationError: postFreezeError,
        matchedPostFreezeContractError: "HostError: Error(Contract, #15)",
        expectedPostFreezeErrorName: "SessionFrozen",
      },
      fleet: {
        tag: TAG,
        executableRefHash,
        liveUntilLedgerBefore: liveUntilBefore,
        liveUntilLedgerAfter: liveUntilAfter,
        liveUntilLedgerDelta: liveUntilAfter - liveUntilBefore,
        extendTtl: {
          txHash: extendResult.hash,
          ledger: extendResult.ledger,
          latestLedgerBefore: latestLedgerBeforeExtend,
          remainingTtlBefore,
          threshold: extendThreshold,
          extendTo,
          maxEntryTtl: archivalSettings.maxEntryTtl,
          minPersistentTtl: archivalSettings.minPersistentTtl,
        },
        vault2ExecutableModeBefore: modeBefore,
        detachTxHash: detachResult.hash,
        detachLedger: detachResult.ledger,
        vault2ExecutableModeAfter: modeAfter,
        upgrade: {
          v2UpgradeWasmHash: vaultUpgradeWasmHash,
          v2UploadTxHash: vaultUpgradeUpload.result.hash,
          v2UploadLedger: vaultUpgradeUpload.result.ledger,
          timelockSecs: FLEET_TIMELOCK_SECS.toString(),
          proposeTxHash: proposeResult.hash,
          proposeLedger: proposeResult.ledger,
          proposedAt: proposedAt.toString(),
          earlyExecuteSimulationError: earlyExecuteError,
          executeTxHash: executeResult.hash,
          executeLedger: executeResult.ledger,
          executableRefAfterUpgrade: upgradedRefHash,
          vault2ModeAfterFleetUpgrade: vault2ModeAfterUpgrade,
        },
      },
      benchmarkSetup: {
        invoice2ApprovalTxHash: approve2Result.hash,
        invoice2ApprovalLedger: approve2Result.ledger,
      },
    },
  };

  const benchmark = {
    status: "testnet_verified",
    network: "testnet",
    generatedAt: finishedAt,
    iterations: BENCH_ITERATIONS,
    rows: benchmarkRows,
    notes: [
      "Host CPU instructions, read bytes, write bytes and feeStroops are from real Soroban Testnet RPC simulateTransaction calls (minResourceFee, excluding inclusion fee).",
      "Ed25519 rows report both worker settle_invoice (account auth + token SAC transfer + merchant record_receipt) and source deposit_muxed (single persistent entry write) so writes are never compared blindly across dissimilar operations.",
      "ML-DSA rows simulate the owner set_budget(60000000) call with ML-DSA + Ed25519 root __check_auth authorization on each deployed vault.",
      "Client sign/verify medians use 10 iterations: Ed25519 keypair sign/verify and ML-DSA root authorization entry signing plus FIPS 204 verification via @aegispq/sdk.",
    ],
  };

  const proofPaths = [
    resolve(ROOT, "evidence/testnet/proof.json"),
    resolve(ROOT, "apps/web/public/data/proof.json"),
  ];
  const benchmarkPaths = [
    resolve(ROOT, "evidence/testnet/benchmark.json"),
    resolve(ROOT, "apps/web/public/data/benchmark.json"),
  ];

  for (const outputPath of [...proofPaths, ...benchmarkPaths]) {
    mkdirSync(dirname(outputPath), { recursive: true });
  }
  for (const outputPath of proofPaths) {
    writeFileSync(outputPath, `${JSON.stringify(proof, null, 2)}\n`);
  }
  for (const outputPath of benchmarkPaths) {
    writeFileSync(outputPath, `${JSON.stringify(benchmark, null, 2)}\n`);
  }

  const resultsPath = resolve(ROOT, "benches/results.json");
  const results = existsSync(resultsPath)
    ? JSON.parse(readFileSync(resultsPath, "utf8"))
    : { schema: "aegispq.bench.v1" };
  results.host = {
    status: "testnet_verified",
    network: "testnet",
    generatedAt: finishedAt,
    rows: benchmarkRows,
  };
  mkdirSync(dirname(resultsPath), { recursive: true });
  writeFileSync(resultsPath, `${JSON.stringify(results, null, 2)}\n`);

  console.log("PASS Testnet proof verified");
  console.log(`  aegis-fleet        ${fleetId}`);
  console.log(`  aegis-merchant     ${merchantId}`);
  console.log(`  aegis-vault-v1     ${vault1Id}`);
  console.log(`  aegis-vault-v2     ${vault2Id}`);
  console.log(`  xlm-sac            ${xlmSac}`);
  console.log(`  transactions       ${transactions.length}`);
  console.log(`  wrote ${proofPaths[0]}`);
  console.log(`  wrote ${proofPaths[1]}`);
  console.log(`  wrote ${benchmarkPaths[0]}`);
  console.log(`  wrote ${benchmarkPaths[1]}`);
  console.log(`  updated ${resultsPath}`);
}

const selfPath = fileURLToPath(import.meta.url);
const invokedPath = process.argv[1] ? resolve(process.argv[1]) : null;
let directRun = invokedPath !== null && invokedPath === selfPath;
let symlinkRun = false;
if (invokedPath !== null && !directRun && existsSync(invokedPath)) {
  try {
    const invokedReal = realpathSync(invokedPath);
    const selfReal = realpathSync(selfPath);
    if (invokedReal === selfReal) {
      symlinkRun = true;
      directRun = true;
    }
  } catch {
    // If realpath fails, fall through to normal import/no-run behavior.
  }
}

if (symlinkRun) {
  console.error(
    `FAILED: invoke ${selfPath} by its real path, not through symlink ${invokedPath}`,
  );
  process.exit(2);
}

if (directRun) {
  const entry = process.argv.includes("--self-check") ? runSelfCheck : main;
  entry().catch((error) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`FAILED: ${redactRpcUrl(message)}`);
    process.exit(1);
  });
}
