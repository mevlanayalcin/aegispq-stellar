#!/usr/bin/env node
/**
 * Verifies committed Stellar Testnet proof & benchmark integrity (--offline)
 * and, when online, confirms the settle transaction in proof.json against live
 * Soroban Testnet RPC with automatic Horizon Testnet archival fallback (--live).
 *
 * Exit codes:
 *   0 - verification passed
 *   1 - committed proof/benchmark integrity check failed (tamper / mismatch)
 *   2 - live chain verification failed (explicit FAILED status or field mismatch)
 *   3 - live chain check skipped (offline mode, network unreachable, or retention expired)
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_RPC_URL = process.env.STELLAR_RPC_URL || "https://soroban-testnet.stellar.org";
const DEFAULT_HORIZON_URL =
  process.env.STELLAR_HORIZON_URL || "https://horizon-testnet.stellar.org";

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function readJson(path, label) {
  if (!existsSync(path)) {
    throw new Error(`missing ${label}: ${path}`);
  }
  return JSON.parse(readFileSync(path, "utf8"));
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

export function verifyOfflineIntegrity() {
  const proofPath = resolve(ROOT, "evidence/testnet/proof.json");
  const benchPath = resolve(ROOT, "evidence/testnet/benchmark.json");
  const webProofPath = resolve(ROOT, "apps/web/public/data/proof.json");
  const webBenchPath = resolve(ROOT, "apps/web/public/data/benchmark.json");

  const proof = readJson(proofPath, "evidence/testnet/proof.json");
  const bench = readJson(benchPath, "evidence/testnet/benchmark.json");
  assert(existsSync(webProofPath), "missing apps/web/public/data/proof.json");
  assert(existsSync(webBenchPath), "missing apps/web/public/data/benchmark.json");

  assert(
    sha256File(proofPath) === sha256File(webProofPath),
    "SHA-256 mismatch between evidence/testnet/proof.json and apps/web/public/data/proof.json",
  );
  assert(
    sha256File(benchPath) === sha256File(webBenchPath),
    "SHA-256 mismatch between evidence/testnet/benchmark.json and apps/web/public/data/benchmark.json",
  );

  assert(proof.status === "testnet_verified", `unexpected proof.status: ${proof.status}`);
  assert(proof.protocolVersion === 30, `unexpected protocolVersion: ${proof.protocolVersion}`);

  const contractKeys = Object.keys(proof.contracts || {});
  assert(contractKeys.length === 5, `expected 5 contracts, got ${contractKeys.length}`);
  for (const key of contractKeys) {
    assert(
      typeof proof.contracts[key]?.contractId === "string" &&
        /^C[A-Z2-7]{55}$/.test(proof.contracts[key].contractId),
      `invalid contractId for ${key}`,
    );
  }

  assert(
    Array.isArray(proof.transactions) && proof.transactions.length === 24,
    `expected 24 transactions, got ${proof.transactions?.length}`,
  );
  for (const tx of proof.transactions) {
    assert(
      typeof tx.hash === "string" && /^[0-9a-f]{64}$/.test(tx.hash),
      `invalid tx hash in transactions: ${String(tx?.hash)}`,
    );
    assert(tx.status === "SUCCESS", `tx ${tx.hash} status is ${String(tx.status)}`);
    assert(
      Number.isInteger(tx.ledger) && tx.ledger > 0,
      `invalid ledger for tx ${tx.hash}: ${String(tx?.ledger)}`,
    );
  }

  const vs = proof.evidence?.verticalSlice;
  assert(vs && typeof vs === "object", "missing evidence.verticalSlice");
  assert(
    vs.vault === proof.contracts["aegis-vault-v1"]?.contractId,
    "verticalSlice.vault does not match contracts['aegis-vault-v1'].contractId",
  );
  assert(
    vs.merchant === proof.contracts["aegis-merchant"]?.contractId,
    "verticalSlice.merchant does not match contracts['aegis-merchant'].contractId",
  );
  assert(
    typeof vs.workerATxHash === "string" && /^[0-9a-f]{64}$/.test(vs.workerATxHash),
    `invalid workerATxHash: ${String(vs?.workerATxHash)}`,
  );
  assert(
    Number.isInteger(vs.workerALedger) && vs.workerALedger > 0,
    `invalid workerALedger: ${String(vs?.workerALedger)}`,
  );

  const settleRecord = proof.transactions.find((t) => t.hash === vs.workerATxHash);
  assert(
    settleRecord,
    `workerATxHash ${vs.workerATxHash} is absent from proof.transactions`,
  );
  assert(
    settleRecord.ledger === vs.workerALedger,
    `workerATxHash ledger mismatch: verticalSlice=${vs.workerALedger} transactions=${settleRecord.ledger}`,
  );
  if (vs.workerAFeeStroops !== undefined) {
    assert(
      String(settleRecord.feeStroops) === String(vs.workerAFeeStroops),
      `workerAFeeStroops mismatch: verticalSlice=${vs.workerAFeeStroops} transactions=${settleRecord.feeStroops}`,
    );
  }

  // Validate raw RPC simulation error strings directly (not just static matched* labels).
  const dupRawErr = String(vs.workerBSimulation?.error ?? "").split(/\r?\n/, 1)[0].trim();
  assert(
    /^HostError:\s*Error\(Contract,\s*#22\)/.test(dupRawErr),
    `workerBSimulation.error missing leading Contract #22 (AlreadyPaid): "${dupRawErr}"`,
  );
  assert(
    vs.workerBSimulation?.matchedContractError === "HostError: Error(Contract, #22)",
    "workerBSimulation.matchedContractError mismatch",
  );

  const freeze = proof.evidence?.sessionFreeze;
  assert(freeze && typeof freeze === "object", "missing evidence.sessionFreeze");
  const freezeRawErr = String(freeze.postFreezeSimulationError ?? "").split(/\r?\n/, 1)[0].trim();
  assert(
    /^HostError:\s*Error\(Contract,\s*#15\)/.test(freezeRawErr),
    `sessionFreeze.postFreezeSimulationError missing leading Contract #15 (SessionFrozen): "${freezeRawErr}"`,
  );
  assert(
    freeze.matchedPostFreezeContractError === "HostError: Error(Contract, #15)",
    "sessionFreeze.matchedPostFreezeContractError mismatch",
  );

  assert(
    proof.invariantsVerified?.verticalSliceOneInvoiceTwoWorkersOneDebit === true &&
      proof.invariantsVerified?.duplicateWorkerBRejectedAlreadyPaid22 === true &&
      proof.invariantsVerified?.workerBSessionFrozenSameLedger === true &&
      proof.invariantsVerified?.fleetUpgradeProposedAndExecutedAfterTimelock === true,
    "invariantsVerified assertions failed",
  );

  const upgrade = proof.evidence?.fleet?.upgrade;
  assert(
    upgrade &&
      typeof upgrade.proposeTxHash === "string" &&
      typeof upgrade.executeTxHash === "string" &&
      upgrade.executableRefAfterUpgrade === upgrade.v2UpgradeWasmHash,
    "fleet upgrade evidence incomplete or inconsistent",
  );

  assert(bench.status === "testnet_verified", `unexpected bench.status: ${bench.status}`);
  assert(
    Array.isArray(bench.rows) && bench.rows.length === 5,
    `expected 5 benchmark rows, got ${bench.rows?.length}`,
  );

  return {
    proof,
    bench,
    workerATxHash: vs.workerATxHash,
    workerALedger: vs.workerALedger,
    vault: vs.vault,
    workerAFeeStroops: vs.workerAFeeStroops ? String(vs.workerAFeeStroops) : null,
  };
}

async function fetchWithTimeout(url, options, timeoutMs = 8000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function verifyEnvelopeInvokesVault(envelopeXdr, vaultId) {
  const { Networks, StrKey, TransactionBuilder } = await import("@stellar/stellar-sdk");
  const parsed = TransactionBuilder.fromXDR(envelopeXdr, Networks.TESTNET);
  const ops = Array.isArray(parsed.operations) ? parsed.operations : [];
  for (const op of ops) {
    if (op?.type !== "invokeHostFunction") continue;
    const contractBytes = op.func?.value?.contractAddress?.contractId?.value;
    const fnBytes = op.func?.value?.functionName?.bytes;
    if (contractBytes) {
      const invokedContract = StrKey.encodeContract(Buffer.from(contractBytes));
      const fnName = fnBytes ? Buffer.from(fnBytes).toString("utf8") : "";
      if (invokedContract === vaultId && fnName === "settle_invoice") {
        return true;
      }
    }
  }
  return false;
}

export async function verifyLiveChain() {
  if (process.env.AEGISPQ_OFFLINE === "1") {
    return { status: "skipped", reason: "offline mode (AEGISPQ_OFFLINE=1)" };
  }

  let info;
  try {
    info = verifyOfflineIntegrity();
  } catch (err) {
    return { status: "integrity_fail", reason: err instanceof Error ? err.message : String(err) };
  }

  const { workerATxHash, workerALedger, vault, workerAFeeStroops } = info;
  let rpcNote = null;
  let rpcPayload = null;

  try {
    const res = await fetchWithTimeout(DEFAULT_RPC_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "getTransaction",
        params: { hash: workerATxHash },
      }),
    });
    if (res.ok) {
      rpcPayload = await res.json();
    } else {
      rpcNote = `RPC HTTP ${res.status}`;
    }
  } catch (err) {
    rpcNote = `RPC unreachable (${err instanceof Error ? err.message : String(err)})`;
  }

  if (rpcPayload) {
    const result = rpcPayload.result;
    if (result?.status === "SUCCESS") {
      if (Number(result.ledger) !== workerALedger) {
        return {
          status: "chain_fail",
          reason: `RPC ledger mismatch for ${workerATxHash}: chain=${result.ledger}, proof.json=${workerALedger}`,
        };
      }
      if (result.envelopeXdr) {
        const matchesVault = await verifyEnvelopeInvokesVault(result.envelopeXdr, vault);
        if (!matchesVault) {
          return {
            status: "chain_fail",
            reason: `RPC envelopeXdr for ${workerATxHash} does not invoke settle_invoice on vault ${vault}`,
          };
        }
      }
      if (result.resultXdr && workerAFeeStroops) {
        const { xdr } = await import("@stellar/stellar-sdk");
        const txRes = xdr.TransactionResult.fromXDR(result.resultXdr, "base64");
        const chainFee = txRes.feeCharged.toString();
        if (chainFee !== workerAFeeStroops) {
          return {
            status: "chain_fail",
            reason: `RPC feeCharged mismatch for ${workerATxHash}: chain=${chainFee}, proof.json=${workerAFeeStroops}`,
          };
        }
      }
      // Verify all recorded transactions in proof.json match on-chain status & ledger.
      const others = info.proof.transactions.filter((t) => t.hash !== workerATxHash);
      const otherChecks = await Promise.all(
        others.map(async (t) => {
          const oRes = await fetchWithTimeout(DEFAULT_RPC_URL, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "getTransaction",
              params: { hash: t.hash },
            }),
          });
          if (!oRes.ok) return { hash: t.hash, ok: false, err: `HTTP ${oRes.status}` };
          const oJson = await oRes.json();
          const r = oJson?.result;
          if (!r || r.status !== "SUCCESS" || Number(r.ledger) !== t.ledger) {
            return {
              hash: t.hash,
              ok: false,
              err: `status=${String(r?.status)} ledger=${String(r?.ledger)} expected=${t.ledger}`,
            };
          }
          return { hash: t.hash, ok: true };
        }),
      );
      const mismatch = otherChecks.find((c) => !c.ok);
      if (mismatch) {
        return {
          status: "chain_fail",
          reason: `RPC batch check failed for TX ${mismatch.hash}: ${mismatch.err}`,
        };
      }
      return {
        status: "pass",
        detail: `live Soroban RPC verified all ${info.proof.transactions.length} TXs == SUCCESS (settle TX ${workerATxHash} @ ledger ${workerALedger}, vault ${vault}, fee ${workerAFeeStroops})`,
      };
    }
    if (result?.status === "FAILED") {
      return {
        status: "chain_fail",
        reason: `live Soroban RPC reported status=FAILED for ${workerATxHash}`,
      };
    }
    rpcNote = `RPC status=${String(result?.status ?? "unknown")}`;
  }

  // Archival fallback via Horizon Testnet when Soroban RPC returns NOT_FOUND
  // (after ~120,959 ledgers / ~7 days) or is unreachable.
  let horizonStatus = null;
  let horizonTx = null;
  let horizonErr = null;
  try {
    const hRes = await fetchWithTimeout(`${DEFAULT_HORIZON_URL}/transactions/${workerATxHash}`, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    horizonStatus = hRes.status;
    if (hRes.ok) {
      horizonTx = await hRes.json();
    }
  } catch (err) {
    horizonErr = err instanceof Error ? err.message : String(err);
  }

  if (horizonTx) {
    if (horizonTx.id !== workerATxHash) {
      return {
        status: "chain_fail",
        reason: `Horizon returned mismatched id ${String(horizonTx.id)} for ${workerATxHash}`,
      };
    }
    if (horizonTx.successful !== true) {
      return {
        status: "chain_fail",
        reason: `Horizon reported successful=${String(horizonTx.successful)} for ${workerATxHash}`,
      };
    }
    if (Number(horizonTx.ledger) !== workerALedger) {
      return {
        status: "chain_fail",
        reason: `Horizon ledger mismatch for ${workerATxHash}: chain=${horizonTx.ledger}, proof.json=${workerALedger}`,
      };
    }
    if (workerAFeeStroops && String(horizonTx.fee_charged) !== workerAFeeStroops) {
      return {
        status: "chain_fail",
        reason: `Horizon fee_charged mismatch for ${workerATxHash}: chain=${horizonTx.fee_charged}, proof.json=${workerAFeeStroops}`,
      };
    }
    if (typeof horizonTx.envelope_xdr === "string") {
      const matchesVault = await verifyEnvelopeInvokesVault(horizonTx.envelope_xdr, vault);
      if (!matchesVault) {
        return {
          status: "chain_fail",
          reason: `Horizon envelope_xdr for ${workerATxHash} does not invoke settle_invoice on vault ${vault}`,
        };
      }
    }
    return {
      status: "pass",
      detail: `archival Horizon fallback (${rpcNote}) verified TX ${workerATxHash} == successful @ ledger ${workerALedger}, vault ${vault}`,
    };
  }

  return {
    status: "skipped",
    reason: horizonErr
      ? `${rpcNote}; Horizon unreachable (${horizonErr})`
      : `${rpcNote}; Horizon archival HTTP ${horizonStatus} (past Testnet retention or Testnet reset)`,
  };
}

async function main() {
  const mode = process.argv.includes("--live") ? "live" : "offline";
  if (mode === "offline") {
    try {
      const info = verifyOfflineIntegrity();
      console.log(
        `contracts: ${Object.keys(info.proof.contracts).length} txs: ${info.proof.transactions.length} benchRows: ${info.bench.rows.length} settleTx: ${info.workerATxHash} ledger: ${info.workerALedger}`,
      );
      process.exit(0);
    } catch (err) {
      console.error(`FAIL integrity: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  }

  const res = await verifyLiveChain();
  if (res.status === "pass") {
    console.log(res.detail);
    process.exit(0);
  }
  if (res.status === "skipped") {
    console.log(`SKIPPED: ${res.reason}`);
    process.exit(3);
  }
  console.error(`FAIL ${res.status}: ${res.reason}`);
  process.exit(res.status === "integrity_fail" ? 1 : 2);
}

const selfPath = fileURLToPath(import.meta.url);
if (process.argv[1] && resolve(process.argv[1]) === selfPath) {
  main().catch((err) => {
    console.error(`FAIL: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
