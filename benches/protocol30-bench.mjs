#!/usr/bin/env node
/**
 * Protocol 30 cost harness.
 *
 * What this script measures locally, with no network:
 *   - the exact XDR size of the authorization entry this repository builds;
 *   - ML-DSA key generation, signing and verification wall-clock time;
 *   - the FIPS 204 signature and public key sizes.
 *
 * What it measures only when a real Soroban host answers:
 *   - CPU instructions, memory bytes and the inclusion fee for the same
 *     authorization, through `simulateTransaction`.
 *
 * It never invents a host number. If no RPC endpoint or funded source account
 * is configured, the JSON records `"status": "not-attempted"` and the reason.
 *
 * Usage:
 *   node benches/protocol30-bench.mjs [--json PATH] [--iterations N]
 *
 * Optional host run:
 *   AEGISPQ_BENCH_RPC=https://soroban-testnet.stellar.org \
 *   AEGISPQ_BENCH_SOURCE=S... \
 *   AEGISPQ_BENCH_VAULT=C... \
 *   node benches/protocol30-bench.mjs
 */

import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import {
  Account,
  Keypair,
  Networks,
  TransactionBuilder,
  rpc,
} from "@stellar/stellar-sdk";
import {
  MlDsaSizes,
  approveCall,
  authMessage,
  domainContext,
  invokeOperation,
  keygen,
  networkId,
  signAccountAuthorization,
  signRootAuthorization,
  verify,
} from "@aegispq/sdk";

const VAULT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
const MERCHANT = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526";
const TOKEN = "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ";
const WORKER = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 3)).publicKey();
const ML_SEED = new Uint8Array(32).fill(7);
const ED_SEED = new Uint8Array(32).fill(8);
const ITERATIONS = Number(process.env.AEGISPQ_BENCH_ITERATIONS ?? 30);
const EXPIRATION = 50_000;

let lastRootAuth = null;

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? (sorted[middle - 1] + sorted[middle]) / 2
    : sorted[middle];
}

function timeIt(fn) {
  const samples = [];
  for (let i = 0; i < ITERATIONS; i += 1) {
    const start = performance.now();
    fn();
    samples.push(performance.now() - start);
  }
  return { medianMs: median(samples), samples };
}

async function timeAsync(fn) {
  const samples = [];
  for (let i = 0; i < ITERATIONS; i += 1) {
    const start = performance.now();
    await fn();
    samples.push(performance.now() - start);
  }
  return { medianMs: median(samples), samples };
}

function call() {
  return approveCall({
    vault: VAULT,
    merchant: MERCHANT,
    invoiceId: 1n,
    token: TOKEN,
    amount: 25_000_000n,
    deadline: 1_700_086_400n,
    agents: [WORKER],
  });
}

async function classicalRow() {
  const keypair = Keypair.fromRawEd25519Seed(Buffer.from(ED_SEED));
  const auth = await signAccountAuthorization({
    call: call(),
    keypair,
    networkPassphrase: Networks.TESTNET,
    expirationLedger: EXPIRATION,
    nonce: 11n,
  });
  const message = Buffer.alloc(32, 5);
  const signature = keypair.sign(message);
  const signTiming = timeIt(() => keypair.sign(message));
  const verifyTiming = timeIt(() => keypair.verify(message, signature));
  return {
    variant: "Ed25519 (account auth)",
    publicKeyBytes: 32,
    signatureBytes: 64,
    authEntryBytes: auth.toXDR().length,
    keygenMsMedian: 0,
    signMsMedian: signTiming.medianMs,
    verifyMsMedian: verifyTiming.medianMs,
  };
}

async function rootRow(level) {
  const pair = keygen(level, ML_SEED);
  const context = domainContext({
    networkId: networkId(Networks.TESTNET),
    contractAddress: VAULT,
  });
  const message = authMessage(level, new Uint8Array(32).fill(2));
  const auth = await signRootAuthorization({
    call: call(),
    level,
    mlDsaSecretKey: pair.secretKey,
    ed25519SecretKey: ED_SEED,
    networkPassphrase: Networks.TESTNET,
    expirationLedger: EXPIRATION,
    nonce: 12n,
  });
  lastRootAuth = auth;
  const keygenTiming = timeIt(() => keygen(level, ML_SEED));
  const signTiming = await timeAsync(() =>
    signRootAuthorization({
      call: call(),
      level,
      mlDsaSecretKey: pair.secretKey,
      ed25519SecretKey: ED_SEED,
      networkPassphrase: Networks.TESTNET,
      expirationLedger: EXPIRATION,
      nonce: 12n,
    }),
  );
  const proof = auth.credentials.value.addressCredentials.signature.value ?? [];
  const ml = proof.find((entry) => entry.key.value === "ml_dsa");
  const nested = ml?.val.value[1]?.value;
  const mlBytes = new Uint8Array(nested?.value ?? nested ?? []);
  if (mlBytes.length !== MlDsaSizes[level].signature) {
    throw new Error(`${level}: could not read the ML-DSA signature out of the auth entry`);
  }
  const verifyTiming = timeIt(() => verify(level, mlBytes, message, pair.publicKey, context));
  return {
    variant: `ML-DSA-${level.slice(3)} + Ed25519`,
    publicKeyBytes: pair.publicKey.length,
    signatureBytes: MlDsaSizes[level].signature,
    authEntryBytes: auth.toXDR().length,
    keygenMsMedian: keygenTiming.medianMs,
    signMsMedian: signTiming.medianMs,
    verifyMsMedian: verifyTiming.medianMs,
  };
}

async function measureHost(auth) {
  const rpcUrl = process.env.AEGISPQ_BENCH_RPC;
  const sourceSecret = process.env.AEGISPQ_BENCH_SOURCE;
  const vault = process.env.AEGISPQ_BENCH_VAULT;
  if (!rpcUrl || !sourceSecret || !vault) {
    return {
      status: "not-attempted",
      reason:
        "set AEGISPQ_BENCH_RPC, AEGISPQ_BENCH_SOURCE and AEGISPQ_BENCH_VAULT to measure the host cost of a deployed vault",
    };
  }
  const source = Keypair.fromSecret(sourceSecret);
  const server = new rpc.Server(rpcUrl, { allowHttp: rpcUrl.startsWith("http://") });
  const account = await server.getAccount(source.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: "1000000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(invokeOperation(call(), auth ? [auth] : []))
    .setTimeout(60)
    .build();
  const simulation = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(simulation)) {
    return { status: "error", reason: simulation.error };
  }
  const cpuInsns = simulation.cost?.cpuInsns ?? null;
  const memBytes = simulation.cost?.memBytes ?? null;
  return {
    status: "ok",
    variant: "ML-DSA-87 + Ed25519",
    cpuInstructions: cpuInsns === null ? null : Number(cpuInsns),
    memBytes: memBytes === null ? null : Number(memBytes),
    minResourceFeeStroops: simulation.minResourceFee ?? null,
    latestLedger: simulation.latestLedger ?? null,
  };
}

const startedAt = new Date().toISOString();
const rows = [await classicalRow()];
for (const level of ["Dsa44", "Dsa65", "Dsa87"]) rows.push(await rootRow(level));

let host;
try {
  host = await measureHost(lastRootAuth);
} catch (error) {
  host = { status: "error", reason: error instanceof Error ? error.message : String(error) };
}

const document = {
  schema: "aegispq.bench.v1",
  generatedAt: startedAt,
  network: "testnet",
  mode: host.status === "ok" ? "host" : "local",
  iterations: ITERATIONS,
  rows,
  host,
  notes: [
    "authEntryBytes is the exact XDR length produced by @aegispq/sdk for this repository's vault call.",
    "signMsMedian for ML-DSA rows includes the ML-DSA signature, the mandatory Ed25519 co-signature and XDR assembly.",
    "Host CPU, memory, ledger bytes and fee are recorded only from a real Soroban RPC simulation; absent values are null.",
  ],
};

const outIndex = process.argv.indexOf("--json");
const outPath = resolve(outIndex >= 0 ? process.argv[outIndex + 1] : "benches/results.json");
mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, `${JSON.stringify(document, null, 2)}\n`);

// The static app reads the same measurements from its public directory. It is
// a copy of this document, not a second measurement.
const webPath = resolve("apps/web/public/data/local-benchmark.json");
mkdirSync(dirname(webPath), { recursive: true });
writeFileSync(webPath, `${JSON.stringify(document, null, 2)}\n`);

const header = ["variant", "pk B", "sig B", "entry B", "keygen ms", "sign ms", "verify ms"];
const table = rows.map((row) => [
  row.variant,
  row.publicKeyBytes,
  row.signatureBytes,
  row.authEntryBytes,
  row.keygenMsMedian.toFixed(3),
  row.signMsMedian.toFixed(3),
  row.verifyMsMedian.toFixed(3),
]);
console.log("Protocol 30 authorization cost (local measurements)");
console.table(
  table.map((cells) =>
    Object.fromEntries(cells.map((cell, index) => [header[index], cell])),
  ),
);
console.log(`host cost: ${host.status}${host.reason ? ` — ${host.reason}` : ""}`);
console.log(`wrote ${outPath}`);
