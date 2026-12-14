/**
 * The two evidence documents the dashboard renders.
 *
 * Both are produced by the Testnet run, never by the dashboard: `proof.json`
 * by the deploy and settlement script, `benchmark.json` by the cost harness.
 * Until those scripts run, the files report a `pending_*` status and the panels
 * show an explicit pending state. Nothing in this app invents a hash, a ledger
 * or an instruction count.
 */

import { useEffect, useState } from "react";

export interface ProofContract {
  /** `C...` contract address. */
  contractId: string;
  /** SHA-256 of the installed wasm, lowercase hex, 64 characters. */
  wasmHash?: string;
  /** Short human label, e.g. "aegis-vault v2". */
  label?: string;
  /** Free-form note the deploy script wants shown, e.g. "salt 7". */
  note?: string;
}

export interface ProofTransaction {
  /** `0x`-free transaction hash, 64 hex characters. */
  hash: string;
  label?: string;
  ledger?: number;
  status?: string;
  contract?: string;
  fn?: string;
}

export interface ProofDocument {
  /** `pending_testnet_run` before the scripts run, `testnet_verified` after. */
  status: string;
  network?: string;
  generatedAt?: string;
  /** Keyed by role: `aegis-fleet`, `aegis-merchant`, `aegis-vault-v1`, `xlm-sac`. */
  contracts: Record<string, ProofContract>;
  transactions: ProofTransaction[];
}

export interface BenchmarkRow {
  label: string;
  /** Public key size on the wire, in bytes. */
  pkBytes: number;
  /** Signature size on the wire, in bytes. */
  sigBytes: number;
  /** Host CPU instructions consumed by the on-chain verifier. */
  hostCpuInstructions: number;
  /** Ledger entry bytes read during verification. */
  readBytes: number;
  /** Ledger entry bytes written during settlement. */
  writeBytes: number;
  /** Inclusion fee in stroops, as reported by the simulation. */
  feeStroops: string;
  /** Median client side sign time in milliseconds. */
  clientSignMs: number;
  /** Median client side verify time in milliseconds. */
  clientVerifyMs: number;
}

export interface BenchmarkDocument {
  status: string;
  network?: string;
  generatedAt?: string;
  rows: BenchmarkRow[];
}

export type DocumentState<T> =
  | { kind: "loading" }
  | { kind: "ready"; document: T }
  | { kind: "error"; message: string };

/**
 * Fetch one evidence document relative to the page.
 *
 * `new URL(..., document.baseURI)` keeps the request correct on GitHub Pages
 * where the app is served from a subpath.
 */
export function useDocument<T>(file: string): DocumentState<T> {
  const [state, setState] = useState<DocumentState<T>>({ kind: "loading" });

  useEffect(() => {
    let cancelled = false;
    const url = new URL(file, document.baseURI).toString();
    fetch(url, { cache: "no-store" })
      .then((response) => {
        if (!response.ok) {
          throw new Error(`${file} returned HTTP ${response.status}`);
        }
        return response.json() as Promise<T>;
      })
      .then((document) => {
        if (!cancelled) setState({ kind: "ready", document });
      })
      .catch((error: unknown) => {
        if (cancelled) return;
        setState({
          kind: "error",
          message: error instanceof Error ? error.message : String(error),
        });
      });
    return () => {
      cancelled = true;
    };
  }, [file]);

  return state;
}

/** A document is pending when its producer has not run yet. */
export function isPendingStatus(status: string): boolean {
  return status.startsWith("pending");
}

/** Stellar Expert deep links, testnet only: this app never points at mainnet. */
export function explorerContract(contractId: string): string {
  return `https://stellar.expert/explorer/testnet/contract/${contractId}`;
}

export function explorerTransaction(hash: string): string {
  return `https://stellar.expert/explorer/testnet/tx/${hash}`;
}
