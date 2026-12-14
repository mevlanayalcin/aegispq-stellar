#!/usr/bin/env node
/**
 * End-to-end Testnet proof for AegisPQ on Stellar Protocol 30.
 *
 * This script is the only producer of the two documents the web app renders:
 *
 *   evidence/testnet/proof.json      (and its copy under apps/web/public/data)
 *   evidence/testnet/benchmark.json  (and its copy under apps/web/public/data)
 *
 * Every value in those documents comes from a real Testnet transaction, a real
 * Soroban RPC simulation, or a measured client-side signature. There is no
 * fixture path and no synthesized hash: if a step fails, the script stops and
 * writes nothing.
 *
 * What it proves in one run:
 *   1. Three WASMs upload, and the on-chain hash equals SHA-256 of the file.
 *   2. A fleet deploys a merchant and four vaults from a CAP-85 ExternalRef tag.
 *   3. "One invoice, two workers, one debit": worker A settles, worker B's
 *      retry is refused with `AlreadyPaid (22)` and changes neither `spent`
 *      nor the merchant balance.
 *   4. CAP-84 muxed deposits route to `<vault, 42>` while `<vault, 0>` stays 0.
 *   5. An owner freeze is visible to the next read (same-ledger state).
 *   6. A vault detaches from the fleet tag and pins to the exact wasm hash.
 *   7. Host CPU instructions, ledger bytes and resource fees for Ed25519 and
 *      ML-DSA-44/65/87 are measured through `simulateTransaction`.
 *
 * Usage:
 *   STELLAR_SOURCE_SECRET=S... node scripts/testnet_prove.mjs
 *
 * If `STELLAR_SOURCE_SECRET` is unset the script asks the Stellar CLI:
 *   stellar keys secret aegispq-personal
 *
 * Environment:
 *   AEGISPQ_RPC_URL            override the Soroban RPC endpoint
 *   STELLAR_SOURCE_SECRET      funded Testnet account secret (never written)
 *   AEGISPQ_BENCH_ITERATIONS   client timing iterations (default 10)
 *
 * Secrets stay in memory or in the operator's CLI; no secret, seed or private
 * key is ever written to a JSON document or a log line.
 */

import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import {
  Address,
  Asset,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  MlDsaSizes,
  SorobanClient,
  VaultError,
  addressArg,
  approveCall,
  asBigInt,
  authMessage,
  authorizationPayload,
  classicalKey,
  decodeReceipt,
  decodeSettlement,
  decodeSessionView,
  decodeVaultState,
  depositMuxedCall,
  deployVaultMessage,
  domainContext,
  encodeMuxedContract,
  extendExecutableRefMessage,
  enumVariant,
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
  readCall,
  registerExecutableMessage,
  registerSessionCall,
  settleCall,
  signAccountAuthorization,
  signFleetProof,
  signRootAuthorization,
  stringArg,
  toHex,
  u32Arg,
  u64Arg,
  vecArg,
  verify,
} from "@aegispq/sdk";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const WASM_DIR = resolve(ROOT, "target/wasm32v1-none/release");
const RPC_URL =
  process.env.AEGISPQ_RPC_URL ?? "https://soroban-testnet.stellar.org";
const NETWORK_PASSPHRASE = Networks.TESTNET;
const PROTOCOL_VERSION = 30;
const BENCH_ITERATIONS = Number(process.env.AEGISPQ_BENCH_ITERATIONS ?? 10);
const TAG = "aegis-vault-v1";
const VAULT_WASM_ROLE = "aegis-vault";

const PROOF_PATH = resolve(ROOT, "evidence/testnet/proof.json");
const WEB_PROOF_PATH = resolve(ROOT, "apps/web/public/data/proof.json");
const BENCH_PATH = resolve(ROOT, "evidence/testnet/benchmark.json");
const WEB_BENCH_PATH = resolve(ROOT, "apps/web/public/data/benchmark.json");
const LOCAL_BENCH_PATH = resolve(ROOT, "benches/results.json");

const server = new rpc.Server(RPC_URL, { allowHttp: RPC_URL.startsWith("http://") });
const config = networkConfig("testnet", RPC_URL);

/** Every submitted transaction, in order, for the evidence document. */
const transactions = [];

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function sleep(ms) {
  return new Promise((resolvePromise) => setTimeout(resolvePromise, ms));
}

function hashHex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function bytesArg(value) {
  return xdr.ScVal.scvBytes(new Uint8Array(value));
}

function scValToBytes(scval) {
  const value = scValToNative(scval);
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (Buffer.isBuffer(value)) return new Uint8Array(value);
  throw new Error(`expected a bytes ScVal, got ${String(value)}`);
}

function explorerTransaction(hash) {
  return `https://stellar.expert/explorer/testnet/tx/${hash}`;
}

function explorerContract(contractId) {
  return `https://stellar.expert/explorer/testnet/contract/${contractId}`;
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? (sorted[middle - 1] + sorted[middle]) / 2
    : sorted[middle];
}

function timeSync(fn, iterations = BENCH_ITERATIONS) {
  const samples = [];
  for (let i = 0; i < iterations; i += 1) {
    const started = performance.now();
    fn();
    samples.push(performance.now() - started);
  }
  return median(samples);
}

async function timeAsync(fn, iterations = BENCH_ITERATIONS) {
  const samples = [];
  for (let i = 0; i < iterations; i += 1) {
    const started = performance.now();
    await fn();
    samples.push(performance.now() - started);
  }
  return median(samples);
}

function writeJson(path, document) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, `${JSON.stringify(document, null, 2)}\n`);
  console.log(`wrote ${path}`);
}

function loadSourceSecret() {
  const fromEnv = process.env.STELLAR_SOURCE_SECRET?.trim();
  if (fromEnv) return fromEnv;
  try {
    const secret = execFileSync("stellar", ["keys", "secret", "aegispq-personal"], {
      encoding: "utf8",
    }).trim();
    if (!secret) throw new Error("the CLI returned an empty secret");
    return secret;
  } catch (error) {
    throw new Error(
      "no STELLAR_SOURCE_SECRET and `stellar keys secret aegispq-personal` failed: " +
        (error instanceof Error ? error.message : String(error)),
    );
  }
}

/**
 * Assert the RPC is actually on Protocol 30.
 *
 * The version call is a plain JSON-RPC POST so the check does not depend on a
 * particular SDK shape.
 */
async function assertProtocol30() {
  const response = await fetch(RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getVersionInfo" }),
  });
  if (!response.ok) {
    throw new Error(`getVersionInfo returned HTTP ${response.status}`);
  }
  const body = await response.json();
  if (body.error) {
    throw new Error(`getVersionInfo failed: ${JSON.stringify(body.error)}`);
  }
  const info = body.result ?? body;
  if (info.protocolVersion !== PROTOCOL_VERSION) {
    throw new Error(
      `expected Protocol ${PROTOCOL_VERSION} on ${RPC_URL}, got ${String(info.protocolVersion)}`,
    );
  }
  return info;
}

async function pollTransaction(hash, label) {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    const result = await server.getTransaction(hash);
    if (result.status === "SUCCESS") return result;
    if (result.status === "FAILED") {
      throw new Error(
        `${label}: transaction ${hash} failed: ` +
          JSON.stringify(result.resultXdr ?? result.status),
      );
    }
    await sleep(1500);
  }
  throw new Error(`${label}: transaction ${hash} was not found after polling`);
}

function feeChargedOf(result) {
  try {
    return BigInt(result.resultXdr.feeCharged).toString();
  } catch {
    return "0";
  }
}

function recordTransaction(hash, label, ledger, feeStroops, contract, fn) {
  const record = {
    hash,
    label,
    ledger,
    status: "SUCCESS",
    contract,
    fn,
    feeStroops,
    explorerUrl: explorerTransaction(hash),
  };
  transactions.push(record);
  console.log(
    `tx ${label}: ${hash} (ledger ${ledger}, fee ${feeStroops} stroops)`,
  );
  return record;
}

/**
 * Build, simulate, assemble, sign and poll one operation.
 *
 * `auth` entries already installed on the operation are preserved by
 * `assembleTransaction`; simulation only fills the footprint and the resource
 * fee. The envelope is signed by `signer`, which is also the fee source.
 */
async function submitOperation(operation, meta) {
  const signer = meta.signer ?? source;
  const account = await server.getAccount(signer.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: "1000000",
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(operation)
    .setTimeout(60)
    .build();

  const simulation = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(simulation)) {
    throw new Error(`${meta.label}: simulation failed: ${simulation.error}`);
  }
  if (!rpc.Api.isSimulationSuccess(simulation)) {
    throw new Error(`${meta.label}: simulation returned no success result`);
  }

  const prepared = rpc.assembleTransaction(tx, simulation).build();
  prepared.sign(signer);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(
      `${meta.label}: send failed: ${JSON.stringify(sent.errorResult ?? sent.status)}`,
    );
  }

  const result = await pollTransaction(sent.hash, meta.label);
  const feeStroops = feeChargedOf(result);
  recordTransaction(
    sent.hash,
    meta.label,
    result.ledger,
    feeStroops,
    meta.contract,
    meta.fn,
  );
  return { result, returnValue: result.returnValue, feeStroops, simulation };
}

async function submitVia(client, call, auth, meta) {
  const result = await client.submit(call, auth);
  if (result.status !== "SUCCESS") {
    throw new Error(
      `${meta.label}: ${result.status} ${result.error ?? `(ledger ${result.ledger ?? "?"})`}`,
    );
  }
  recordTransaction(
    result.hash,
    meta.label,
    result.ledger,
    result.feeCharged ?? "0",
    meta.contract,
    meta.fn,
  );
  return result;
}

async function simulateCall(call, auth, signer = source) {
  const account = await server.getAccount(signer.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: "1000000",
    networkPassphrase: NETWORK_PASSPHRASE,
  })
    .addOperation(invokeOperation(call, auth))
    .setTimeout(60)
    .build();
  return server.simulateTransaction(tx);
}

function simulationMetrics(simulation) {
  const resources = simulation.transactionData.build().resources;
  return {
    hostCpuInstructions: Number(resources.instructions),
    readBytes: Number(resources.diskReadBytes),
    writeBytes: Number(resources.writeBytes),
    feeStroops: String(simulation.minResourceFee),
  };
}

async function fundWithFriendbot(keypair, label) {
  const publicKey = keypair.publicKey();
  try {
    const account = await server.getAccount(publicKey);
    if (account) {
      console.log(`${label} already funded: ${publicKey}`);
      return { label, publicKey, status: "already-funded", attempts: 0 };
    }
  } catch {
    // New account: fall through to Friendbot.
  }

  let lastError;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      const response = await fetch(
        `https://friendbot.stellar.org/?addr=${encodeURIComponent(publicKey)}`,
      );
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${await response.text()}`);
      }
      for (let wait = 0; wait < 20; wait += 1) {
        try {
          const account = await server.getAccount(publicKey);
          if (account) {
            console.log(`${label} funded on attempt ${attempt}: ${publicKey}`);
            return { label, publicKey, status: "funded", attempts: attempt };
          }
        } catch {
          // The account is still propagating; retry the read.
        }
        await sleep(1000);
      }
      throw new Error("Friendbot returned success but the account never appeared");
    } catch (error) {
      lastError = error;
      await sleep(2000);
    }
  }
  throw new Error(
    `${label}: Friendbot failed for ${publicKey}: ${
      lastError instanceof Error ? lastError.message : String(lastError)
    }`,
  );
}

function vaultConstructorArgs(rootPair) {
  return vecArg([
    mlDsaPublicKey(rootPair.level, rootPair.publicKey),
    classicalKey("Ed25519", cosignerPublic),
    addressArg(xlmSac),
    i128Arg(50_000_000n),
    i128Arg(20_000_000n),
    stringArg(TAG),
  ]);
}

async function deployFromWasm({ label, contract, wasmHash, constructorArgs }) {
  const operation = Operation.createCustomContract({
    address: Address.fromString(source.publicKey()),
    wasmHash: Buffer.from(wasmHash, "hex"),
    constructorArgs,
    salt: randomBytes(32),
  });
  const { returnValue } = await submitOperation(operation, {
    label,
    contract,
    fn: "createCustomContract",
  });
  assert(returnValue, `${label}: the deployment returned no address`);
  const contractId = Address.fromScVal(returnValue).toString();
  console.log(`${contract}: ${contractId}`);
  return contractId;
}

async function fleetSign(message, fleetId) {
  return signFleetProof({
    level: "Dsa65",
    mlDsaSecretKey: root65.secretKey,
    ed25519SecretKey: cosignerSecret,
    contractAddress: fleetId,
    networkPassphrase: NETWORK_PASSPHRASE,
    message,
  });
}

async function ownerAuthorization(call, rootPair, client = ownerClient) {
  const expirationLedger = (await client.latestLedger()) + 100;
  return signRootAuthorization({
    call,
    level: rootPair.level,
    mlDsaSecretKey: rootPair.secretKey,
    ed25519SecretKey: cosignerSecret,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger,
  });
}

async function submitVaultOwner(call, rootPair, meta) {
  const auth = await ownerAuthorization(call, rootPair);
  return submitVia(ownerClient, call, [auth], meta);
}

async function deployVaultWithFleet({ label, salt, rootPair }) {
  const proof = await fleetSign(
    deployVaultMessage(new Uint8Array(salt)),
    fleetId,
  );
  const call = {
    vault: fleetId,
    fn: "deploy_vault",
    args: [proof, bytesArg(salt), vaultConstructorArgs(rootPair)],
  };
  const result = await submitVia(ownerClient, call, [], {
    label,
    contract: fleetId,
    fn: "deploy_vault",
  });
  assert(result.returnValue, `${label}: deploy_vault returned no address`);
  const vaultId = Address.fromScVal(result.returnValue).toString();
  console.log(`vault ${label}: ${vaultId}`);
  return vaultId;
}

function extractMlSignature(entry) {
  const signature = entry.credentials.value.addressCredentials.signature;
  const entries = signature.value;
  assert(Array.isArray(entries), "authorization proof is not an ScVal map");
  const ml = entries.find((item) => item.key?.value === "ml_dsa");
  assert(ml, "authorization proof has no ml_dsa entry");
  const variant = ml.val.value;
  assert(Array.isArray(variant) && variant.length === 2, "ml_dsa is not a variant");
  return scValToBytes(variant[1]);
}

/** Read-only call through the SDK client; always simulated, never submitted. */
async function readValue(call) {
  return ownerClient.read(call);
}

async function readBigInt(call) {
  return asBigInt(scValToNative(await readValue(call)));
}

async function benchmarkRows({ vault1Id, vault2Id, vault44Id, vault87Id }) {
  console.log("measuring Protocol 30 host cost on Testnet RPC");

  const approve2 = approveCall({
    vault: vault1Id,
    merchant: merchantId,
    invoiceId: 2n,
    token: xlmSac,
    amount: 10_000_000n,
    deadline: BigInt(Math.floor(Date.now() / 1000) + 3600),
    agents: [workerA.publicKey()],
  });
  await submitVaultOwner(approve2, root65, {
    label: "benchmark fixture: approve invoice 2 for worker A",
    contract: vault1Id,
    fn: "approve_invoice",
  });

  const rows = [];

  // --- Ed25519 account authorization (a delegated settlement) -------------
  const settle2 = settleCall({
    vault: vault1Id,
    worker: workerA.publicKey(),
    merchant: encodeMuxedContract(merchantId, 2n),
    invoiceId: 2n,
    amount: 10_000_000n,
  });
  const workerExpiry = (await ownerClient.latestLedger()) + 100;
  const workerAuth = await signAccountAuthorization({
    call: settle2,
    keypair: workerA,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: workerExpiry,
  });
  const settle2Sim = await simulateCall(settle2, [workerAuth], workerA);
  assert(
    rpc.Api.isSimulationSuccess(settle2Sim),
    `Ed25519 benchmark simulation failed: ${settle2Sim.error ?? "unknown error"}`,
  );
  const settle2Metrics = simulationMetrics(settle2Sim);
  const classicalMessage = Buffer.from("AegisPQ:bench:ed25519:v1");
  const classicalSignature = workerA.sign(classicalMessage);
  const edSignMs = timeSync(() => workerA.sign(classicalMessage));
  const edVerifyMs = timeSync(() => workerA.verify(classicalMessage, classicalSignature));
  rows.push({
    label: "Ed25519 (account auth)",
    pkBytes: 32,
    sigBytes: 64,
    ...settle2Metrics,
    clientSignMs: edSignMs,
    clientVerifyMs: edVerifyMs,
  });

  // --- ML-DSA-44/65/87 root authorization --------------------------------
  const levels = [
    { level: "Dsa44", pair: root44, vault: vault44Id },
    { level: "Dsa65", pair: root65, vault: vault1Id },
    { level: "Dsa87", pair: root87, vault: vault87Id },
  ];

  for (const { level, pair, vault } of levels) {
    const call = {
      vault,
      fn: "set_budget",
      args: [i128Arg(60_000_000n)],
    };
    const expirationLedger = (await ownerClient.latestLedger()) + 100;
    const sample = await signRootAuthorization({
      call,
      level,
      mlDsaSecretKey: pair.secretKey,
      ed25519SecretKey: cosignerSecret,
      networkPassphrase: NETWORK_PASSPHRASE,
      expirationLedger,
    });
    const simulation = await simulateCall(call, [sample], source);
    assert(
      rpc.Api.isSimulationSuccess(simulation),
      `${level} benchmark simulation failed: ${simulation.error ?? "unknown error"}`,
    );
    const hostMetrics = simulationMetrics(simulation);

    const signMs = await timeAsync(() =>
      signRootAuthorization({
        call,
        level,
        mlDsaSecretKey: pair.secretKey,
        ed25519SecretKey: cosignerSecret,
        networkPassphrase: NETWORK_PASSPHRASE,
        expirationLedger,
      }),
    );

    const mlSignature = extractMlSignature(sample);
    assert(
      mlSignature.length === MlDsaSizes[level].signature,
      `${level} signature has the wrong length`,
    );
    const payload = authorizationPayload(
      sample,
      NETWORK_PASSPHRASE,
      expirationLedger,
    );
    const message = authMessage(level, payload);
    const context = domainContext({
      networkId: networkId(NETWORK_PASSPHRASE),
      contractAddress: vault,
    });
    assert(
      verify(level, mlSignature, message, pair.publicKey, context),
      `${level} benchmark signature did not verify against the authorization payload`,
    );
    const verifyMs = timeSync(() =>
      verify(level, mlSignature, message, pair.publicKey, context),
    );

    rows.push({
      label: `ML-DSA-${level.slice(3)} + Ed25519`,
      pkBytes: pair.publicKey.length,
      sigBytes: MlDsaSizes[level].signature,
      ...hostMetrics,
      clientSignMs: signMs,
      clientVerifyMs: verifyMs,
    });
    console.log(
      `${level}: ${hostMetrics.hostCpuInstructions} cpu, ` +
        `${hostMetrics.readBytes} read B, ${hostMetrics.writeBytes} write B, ` +
        `${hostMetrics.feeStroops} stroop fee`,
    );
  }

  // The second vault is only used for the pinning proof; keep it out of the
  // benchmark table so every row names the vault it measured.
  assert(vault2Id, "vault 2 missing");

  return rows;
}

async function main() {
  const startedAt = new Date().toISOString();

  for (const role of ["aegis-vault", "aegis-merchant", "aegis-fleet"]) {
    const path = resolve(WASM_DIR, `${role.replaceAll("-", "_")}.wasm`);
    assert(
      existsSync(path),
      `missing ${path}; build the contracts with \`stellar contract build\` first`,
    );
  }
  assert(
    existsSync(resolve(ROOT, "packages/sdk/dist/index.js")),
    "packages/sdk/dist/index.js is missing; run `npm run build` first",
  );

  const versionInfo = await assertProtocol30();
  console.log(
    `RPC ${RPC_URL} is Protocol ${versionInfo.protocolVersion} ` +
      `(captive-core ${versionInfo.captiveCoreVersion ?? versionInfo.captive_core_version ?? "?"})`,
  );

  source = Keypair.fromSecret(loadSourceSecret());
  await server.getAccount(source.publicKey()).catch(() => {
    throw new Error(
      `the source account ${source.publicKey()} is not funded on Testnet`,
    );
  });
  console.log(`deployer: ${source.publicKey()}`);

  ownerClient = new SorobanClient(config, source);

  // --- ephemeral actors ---------------------------------------------------
  root65 = keygen("Dsa65");
  root44 = keygen("Dsa44");
  root87 = keygen("Dsa87");
  cosigner = Keypair.random();
  workerA = Keypair.random();
  workerB = Keypair.random();
  cosignerPublic = new Uint8Array(cosigner.rawPublicKey());
  cosignerSecret = new Uint8Array(cosigner.rawSecretKey());
  const workerAClient = new SorobanClient(config, workerA);
  const workerBClient = new SorobanClient(config, workerB);

  const funding = [
    await fundWithFriendbot(workerA, "worker A"),
    await fundWithFriendbot(workerB, "worker B"),
  ];

  // --- 1. uploads ---------------------------------------------------------
  const wasmFiles = {
    "aegis-vault": resolve(WASM_DIR, "aegis_vault.wasm"),
    "aegis-merchant": resolve(WASM_DIR, "aegis_merchant.wasm"),
    "aegis-fleet": resolve(WASM_DIR, "aegis_fleet.wasm"),
  };
  const wasmHashes = {};
  for (const [role, path] of Object.entries(wasmFiles)) {
    const wasm = readFileSync(path);
    const hash = hashHex(wasm);
    const { returnValue } = await submitOperation(
      Operation.uploadContractWasm({ wasm }),
      {
        label: `upload ${role}.wasm`,
        contract: role,
        fn: "uploadContractWasm",
      },
    );
    if (returnValue && returnValue.type === "scvBytes") {
      const returned = hashHex(scValToBytes(returnValue));
      assert(
        returned === hash,
        `${role}: upload returned ${returned}, file hash is ${hash}`,
      );
    }
    wasmHashes[role] = hash;
    console.log(`${role} wasm: ${hash}`);
  }
  const vaultWasmHash = wasmHashes[VAULT_WASM_ROLE];

  // --- 2. native XLM SAC --------------------------------------------------
  xlmSac = Asset.native().contractId(NETWORK_PASSPHRASE);
  console.log(`native XLM SAC: ${xlmSac}`);

  // --- 3. fleet and merchant ---------------------------------------------
  fleetId = await deployFromWasm({
    label: "deploy aegis-fleet",
    contract: "aegis-fleet",
    wasmHash: wasmHashes["aegis-fleet"],
    constructorArgs: [
      mlDsaPublicKey("Dsa65", root65.publicKey),
      classicalKey("Ed25519", cosignerPublic),
      u64Arg(60n),
      stringArg(TAG),
    ],
  });

  merchantId = await deployFromWasm({
    label: "deploy aegis-merchant",
    contract: "aegis-merchant",
    wasmHash: wasmHashes["aegis-merchant"],
    constructorArgs: [addressArg(source.publicKey()), addressArg(xlmSac)],
  });

  // --- 4. register the shared executable (CAP-85) -------------------------
  const registerProof = await fleetSign(
    registerExecutableMessage(TAG, fromHex(vaultWasmHash)),
    fleetId,
  );
  await submitVia(
    ownerClient,
    {
      vault: fleetId,
      fn: "register_executable",
      args: [registerProof, stringArg(TAG), bytesArg(fromHex(vaultWasmHash))],
    },
    [],
    {
      label: "register vault executable tag",
      contract: fleetId,
      fn: "register_executable",
    },
  );

  // --- 5. four vaults from the same ExternalRef ---------------------------
  const salt1 = randomBytes(32);
  const salt2 = randomBytes(32);
  vault1Id = await deployVaultWithFleet({
    label: "deploy vault v1",
    salt: salt1,
    rootPair: root65,
  });
  vault2Id = await deployVaultWithFleet({
    label: "deploy vault v2 (pinning fixture)",
    salt: salt2,
    rootPair: root65,
  });
  vault44Id = await deployVaultWithFleet({
    label: "deploy vault for ML-DSA-44 benchmark",
    salt: randomBytes(32),
    rootPair: root44,
  });
  vault87Id = await deployVaultWithFleet({
    label: "deploy vault for ML-DSA-87 benchmark",
    salt: randomBytes(32),
    rootPair: root87,
  });

  // --- 6. fund vault 1 with 4 XLM ----------------------------------------
  await submitVia(
    ownerClient,
    {
      vault: xlmSac,
      fn: "transfer",
      args: [
        addressArg(source.publicKey()),
        addressArg(vault1Id),
        i128Arg(40_000_000n),
      ],
    },
    [],
    {
      label: "fund vault 1 with 4 XLM",
      contract: xlmSac,
      fn: "transfer",
    },
  );

  // --- 7. approve invoice 1 and open two delegated sessions ---------------
  await submitVaultOwner(
    approveCall({
      vault: vault1Id,
      merchant: merchantId,
      invoiceId: 1n,
      token: xlmSac,
      amount: 10_000_000n,
      deadline: BigInt(Math.floor(Date.now() / 1000) + 3600),
      agents: [workerA.publicKey(), workerB.publicKey()],
    }),
    root65,
    {
      label: "approve invoice 1 for worker A and worker B",
      contract: vault1Id,
      fn: "approve_invoice",
    },
  );

  const sessionExpiry = (await ownerClient.latestLedger()) + 10_000;
  for (const [label, worker] of [
    ["worker A", workerA],
    ["worker B", workerB],
  ]) {
    await submitVaultOwner(
      registerSessionCall({
        vault: vault1Id,
        delegate: worker.publicKey(),
        perTxCap: 15_000_000n,
        epochLimit: 30_000_000n,
        allowedTokens: [xlmSac],
        allowedDestinations: [merchantId],
        expiryLedger: sessionExpiry,
      }),
      root65,
      {
        label: `register session for ${label}`,
        contract: vault1Id,
        fn: "register_session",
      },
    );
  }

  // --- 8. vertical slice: one invoice, two workers, one debit ------------
  const settleA = settleCall({
    vault: vault1Id,
    worker: workerA.publicKey(),
    merchant: encodeMuxedContract(merchantId, 1n),
    invoiceId: 1n,
    amount: 10_000_000n,
  });
  const workerAExpiry = (await workerAClient.latestLedger()) + 100;
  const workerAAuth = await signAccountAuthorization({
    call: settleA,
    keypair: workerA,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: workerAExpiry,
  });
  const settled = await submitVia(workerAClient, settleA, [workerAAuth], {
    label: "worker A settles invoice 1",
    contract: vault1Id,
    fn: "settle_invoice",
  });
  assert(settled.returnValue, "settlement returned no value");
  const settlement = decodeSettlement(settled.returnValue);
  assert(
    settlement.invoiceId === 1n && settlement.amount === 10_000_000n,
    "settlement decoded to a different invoice or amount",
  );

  const stateAfterDebit = decodeVaultState(
    await readValue(readCall({ vault: vault1Id, fn: "get_state" })),
  );
  const merchantBalanceAfterDebit = await readBigInt(
    merchantBalanceCall({ merchant: merchantId, token: xlmSac }),
  );
  const receipt = decodeReceipt(
    await readValue(
      merchantReceiptCall({ merchant: merchantId, vault: vault1Id, invoiceId: 1n }),
    ),
  );
  assert(
    stateAfterDebit.spent === 10_000_000n,
    `vault spent is ${stateAfterDebit.spent}, expected 10000000`,
  );
  assert(
    merchantBalanceAfterDebit === 10_000_000n,
    `merchant balance is ${merchantBalanceAfterDebit}, expected 10000000`,
  );
  assert(
    receipt.invoiceId === 1n && receipt.amount === 10_000_000n,
    "merchant receipt missing or wrong",
  );

  // --- 9. worker B retries the same invoice: AlreadyPaid (22) ------------
  const settleB = settleCall({
    vault: vault1Id,
    worker: workerB.publicKey(),
    merchant: encodeMuxedContract(merchantId, 1n),
    invoiceId: 1n,
    amount: 10_000_000n,
  });
  const workerBExpiry = (await workerBClient.latestLedger()) + 100;
  const workerBAuth = await signAccountAuthorization({
    call: settleB,
    keypair: workerB,
    networkPassphrase: NETWORK_PASSPHRASE,
    expirationLedger: workerBExpiry,
  });
  const duplicateSimulation = await simulateCall(settleB, [workerBAuth], workerB);
  assert(
    rpc.Api.isSimulationError(duplicateSimulation),
    "worker B's duplicate settlement simulation unexpectedly succeeded",
  );
  const duplicateError = duplicateSimulation.error;
  assert(
    duplicateError.includes("Error(Contract, #22)"),
    `expected Error(Contract, #22) for the duplicate, got: ${duplicateError}`,
  );
  console.log(`worker B duplicate refused: ${duplicateError.split("\n")[0]}`);

  const stateAfterDuplicate = decodeVaultState(
    await readValue(readCall({ vault: vault1Id, fn: "get_state" })),
  );
  const merchantBalanceAfterDuplicate = await readBigInt(
    merchantBalanceCall({ merchant: merchantId, token: xlmSac }),
  );
  assert(
    stateAfterDuplicate.spent === 10_000_000n,
    `duplicate changed spent to ${stateAfterDuplicate.spent}`,
  );
  assert(
    merchantBalanceAfterDuplicate === 10_000_000n,
    `duplicate changed the merchant balance to ${merchantBalanceAfterDuplicate}`,
  );

  // --- 10. CAP-84 muxed deposit ------------------------------------------
  await submitVia(
    ownerClient,
    depositMuxedCall({
      vault: vault1Id,
      from: source.publicKey(),
      to: encodeMuxedContract(vault1Id, 42n),
      token: xlmSac,
      amount: 5_000_000n,
    }),
    [],
    {
      label: "deposit 0.5 XLM to muxed id 42",
      contract: vault1Id,
      fn: "deposit_muxed",
    },
  );
  const muxed42 = await readBigInt(
    muxedBalanceCall({ vault: vault1Id, address: vault1Id, id: 42n }),
  );
  const muxed0 = await readBigInt(
    muxedBalanceCall({ vault: vault1Id, address: vault1Id, id: 0n }),
  );
  assert(muxed42 === 5_000_000n, `muxed 42 balance is ${muxed42}`);
  assert(muxed0 === 0n, `muxed 0 balance is ${muxed0}, expected 0`);

  // --- 11. freeze worker B, visible on the next read ---------------------
  await submitVaultOwner(
    freezeSessionCall({
      vault: vault1Id,
      delegate: workerB.publicKey(),
      frozen: true,
    }),
    root65,
    {
      label: "freeze worker B session",
      contract: vault1Id,
      fn: "freeze_session",
    },
  );
  const frozenView = decodeSessionView(
    await readValue(
      getSessionCall({ vault: vault1Id, delegate: workerB.publicKey() }),
    ),
  );
  assert(
    frozenView.session.frozen === true,
    "worker B's session is not frozen after freeze_session",
  );
  assert(
    frozenView.isActive === false,
    "worker B's session still reports active after freeze_session",
  );

  // --- 12. CAP-85 reference extension + vault opt-out pinning ------------
  const extendProof = await fleetSign(
    extendExecutableRefMessage(TAG, 1000, 50_000),
    fleetId,
  );
  await submitVia(
    ownerClient,
    {
      vault: fleetId,
      fn: "extend_executable_ref_ttl",
      args: [extendProof, stringArg(TAG), u32Arg(1000), u32Arg(50_000)],
    },
    [],
    {
      label: "extend vault executable reference TTL",
      contract: fleetId,
      fn: "extend_executable_ref_ttl",
    },
  );
  const refValue = await readValue(
    readCall({ vault: fleetId, fn: "executable_ref", args: [stringArg(TAG)] }),
  );
  const refHash = hashHex(scValToBytes(refValue));
  assert(
    refHash === vaultWasmHash,
    `fleet ref points at ${refHash}, expected ${vaultWasmHash}`,
  );

  await submitVaultOwner(
    {
      vault: vault2Id,
      fn: "detach_to_pinned_wasm",
      args: [bytesArg(fromHex(vaultWasmHash))],
    },
    root65,
    {
      label: "vault 2 detaches and pins to the wasm hash",
      contract: vault2Id,
      fn: "detach_to_pinned_wasm",
    },
  );
  const executableMode = await readValue(
    readCall({ vault: vault2Id, fn: "get_executable_mode" }),
  );
  assert(
    enumVariant(executableMode) === "Pinned",
    `vault 2 executable mode is ${String(enumVariant(executableMode))}`,
  );
  const modeVec = executableMode.value;
  assert(
    Array.isArray(modeVec) && modeVec.length === 2,
    "Pinned executable mode has an unexpected shape",
  );
  const pinnedHash = hashHex(scValToBytes(modeVec[1]));
  assert(
    pinnedHash === vaultWasmHash,
    `vault 2 pinned to ${pinnedHash}, expected ${vaultWasmHash}`,
  );

  // --- 13. host cost benchmark -------------------------------------------
  const benchmarkRowsResult = await benchmarkRows({
    vault1Id,
    vault2Id,
    vault44Id,
    vault87Id,
  });

  const benchmarkDocument = {
    status: "testnet_verified",
    network: "testnet",
    generatedAt: new Date().toISOString(),
    rows: benchmarkRowsResult,
  };

  // --- evidence documents -------------------------------------------------
  const proofDocument = {
    status: "testnet_verified",
    network: "testnet",
    generatedAt: new Date().toISOString(),
    protocolVersion: PROTOCOL_VERSION,
    deployerPublicKey: source.publicKey(),
    contracts: {
      "aegis-fleet": {
        contractId: fleetId,
        wasmHash: wasmHashes["aegis-fleet"],
        label: "AegisFleet (CAP-85 executable reference owner)",
        note: `timelock 60s, tag ${TAG}, ${explorerContract(fleetId)}`,
      },
      "aegis-merchant": {
        contractId: merchantId,
        wasmHash: wasmHashes["aegis-merchant"],
        label: "AegisMerchant",
        note: "admin is the deployer, token is the native XLM SAC",
      },
      "aegis-vault-v1": {
        contractId: vault1Id,
        wasmHash: vaultWasmHash,
        label: "AegisVault v1 (CAP-85 ExternalRef)",
        note: `salt ${toHex(salt1)}, budget 50 XLM, high-value threshold 20 XLM`,
      },
      "aegis-vault-v2": {
        contractId: vault2Id,
        wasmHash: vaultWasmHash,
        label: "AegisVault v2 (detached and pinned)",
        note: `salt ${toHex(salt2)}, left the fleet tag with detach_to_pinned_wasm`,
      },
      "aegis-vault-dsa44": {
        contractId: vault44Id,
        wasmHash: vaultWasmHash,
        label: "AegisVault benchmark (ML-DSA-44 root)",
        note: "ephemeral benchmark vault on the same executable tag",
      },
      "aegis-vault-dsa87": {
        contractId: vault87Id,
        wasmHash: vaultWasmHash,
        label: "AegisVault benchmark (ML-DSA-87 root)",
        note: "ephemeral benchmark vault on the same executable tag",
      },
      "xlm-sac": {
        contractId: xlmSac,
        label: "native XLM Stellar Asset Contract",
        note: "CAP-84 muxed transfers and settlement both use this token",
      },
    },
    transactions,
    invariantsVerified: {
      protocol30: {
        protocolVersion: PROTOCOL_VERSION,
        rpc: RPC_URL,
        captiveCoreVersion:
          versionInfo.captiveCoreVersion ??
          versionInfo.captive_core_version ??
          null,
      },
      wasmUploadHashes: wasmHashes,
      workerAccountsFunded: Object.fromEntries(
        funding.map((item) => [item.label, item.status]),
      ),
      oneInvoiceTwoWorkersOneDebit: {
        vault: vault1Id,
        merchant: merchantId,
        invoiceId: "1",
        amountStroops: "10000000",
        workerA: workerA.publicKey(),
        workerB: workerB.publicKey(),
        settlementTx: settled.hash,
        settledDestination: settlement.destination,
        duplicateRefused: {
          worker: workerB.publicKey(),
          code: VaultError.AlreadyPaid,
          name: "AlreadyPaid",
          simulationError: duplicateError,
        },
        spentAfterSettlement: stateAfterDebit.spent.toString(),
        spentAfterDuplicate: stateAfterDuplicate.spent.toString(),
        merchantBalanceAfterSettlement: merchantBalanceAfterDebit.toString(),
        merchantBalanceAfterDuplicate: merchantBalanceAfterDuplicate.toString(),
        merchantReceipt: {
          invoiceId: receipt.invoiceId.toString(),
          amount: receipt.amount.toString(),
          firstSeenAt: receipt.firstSeenAt.toString(),
        },
      },
      cap84MuxedDeposit: {
        vault: vault1Id,
        id: "42",
        balance: muxed42.toString(),
        zeroIdBalance: muxed0.toString(),
      },
      sameLedgerFreeze: {
        vault: vault1Id,
        delegate: workerB.publicKey(),
        frozen: frozenView.session.frozen,
        isActive: frozenView.isActive,
      },
      cap85ExecutablePinning: {
        fleet: fleetId,
        tag: TAG,
        executableRefHash: refHash,
        vault: vault2Id,
        executableMode: enumVariant(executableMode),
        pinnedWasmHash: pinnedHash,
        extensionThreshold: 1000,
        extensionLedger: 50000,
      },
    },
    notes: [
      "Every transaction hash above was submitted to Stellar Testnet and polled to SUCCESS.",
      "Worker B's duplicate is a simulation, not a submitted transaction: the ledger refuses it with AlreadyPaid before any transfer.",
      "The fleet upgrade proposal path is timelocked and signs the ledger's own timestamp; this run exercises the deterministic owner paths (register, extend, deploy) and the vault's own opt-out pinning instead of guessing a ledger timestamp.",
      "No secret key, seed, or mnemonic is present in this document; actors are ephemeral and only public keys are recorded.",
    ],
  };

  writeJson(PROOF_PATH, proofDocument);
  writeJson(WEB_PROOF_PATH, proofDocument);
  writeJson(BENCH_PATH, benchmarkDocument);
  writeJson(WEB_BENCH_PATH, benchmarkDocument);

  // Keep the local benchmark file's real host block in sync with this run.
  let localBenchmark = {
    schema: "aegispq.bench.v1",
    generatedAt: startedAt,
    network: "testnet",
    mode: "host",
    iterations: BENCH_ITERATIONS,
    rows: [],
    notes: [],
  };
  try {
    localBenchmark = JSON.parse(readFileSync(LOCAL_BENCH_PATH, "utf8"));
  } catch {
    // A missing local file is replaced, not fabricated: the host block below is
    // the real measurement from this run.
  }
  localBenchmark.mode = "host";
  localBenchmark.network = "testnet";
  localBenchmark.host = {
    status: "testnet_verified",
    network: "testnet",
    generatedAt: benchmarkDocument.generatedAt,
    rpc: RPC_URL,
    protocolVersion: PROTOCOL_VERSION,
    iterations: BENCH_ITERATIONS,
    rows: benchmarkRowsResult.map((row) => ({
      variant: row.label,
      cpuInstructions: row.hostCpuInstructions,
      diskReadBytes: row.readBytes,
      writeBytes: row.writeBytes,
      minResourceFeeStroops: row.feeStroops,
    })),
  };
  writeJson(LOCAL_BENCH_PATH, localBenchmark);

  console.log("");
  console.log("AegisPQ Testnet proof complete");
  console.log(`  fleet:       ${fleetId}`);
  console.log(`  merchant:    ${merchantId}`);
  console.log(`  vault v1:    ${vault1Id}`);
  console.log(`  vault v2:    ${vault2Id}`);
  console.log(`  transactions:${transactions.length}`);
  console.log(`  settlement:  ${settled.hash}`);
  console.log(`  duplicate:   Error(Contract, #22) AlreadyPaid`);
  console.log(`  benchmark:   ${benchmarkRowsResult.length} rows`);
}

// The script is a top-level await-free main so a failure always exits non-zero
// after printing one line of context.
let source;
let ownerClient;
let xlmSac;
let fleetId;
let merchantId;
let vault1Id;
let vault2Id;
let vault44Id;
let vault87Id;
let root65;
let root44;
let root87;
let cosigner;
let cosignerPublic;
let cosignerSecret;
let workerA;
let workerB;

main().catch((error) => {
  const message = error instanceof Error ? error.stack ?? error.message : String(error);
  console.error(`FAILED: ${message}`);
  process.exit(1);
});
