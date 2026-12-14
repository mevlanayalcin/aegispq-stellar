/**
 * Soroban RPC access.
 *
 * Reads are simulations: they never change the ledger. Writes are prepared,
 * signed and polled to a final status. Nothing here retries a write blindly: a
 * retry after an unknown outcome is exactly the duplicate-payment case the
 * vault exists to refuse, so the caller decides.
 */

import {
  Account,
  Keypair,
  Networks,
  TransactionBuilder,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";
import { invokeOperation, type ContractCall } from "./tx.js";

export interface NetworkConfig {
  name: string;
  rpcUrl: string;
  passphrase: string;
}

const NETWORKS: Record<string, NetworkConfig> = {
  testnet: {
    name: "testnet",
    rpcUrl: "https://soroban-testnet.stellar.org",
    passphrase: Networks.TESTNET,
  },
  futurenet: {
    name: "futurenet",
    rpcUrl: "https://rpc-futurenet.stellar.org",
    passphrase: Networks.FUTURENET,
  },
  mainnet: {
    name: "mainnet",
    rpcUrl: "https://mainnet.sorobanrpc.com",
    passphrase: Networks.PUBLIC,
  },
  local: {
    name: "local",
    rpcUrl: "http://localhost:8000/soroban/rpc",
    passphrase: "Standalone Network ; February 2017",
  },
};

export function networkConfig(name: string, overrideUrl?: string): NetworkConfig {
  const base = NETWORKS[name];
  if (!base) {
    throw new Error(
      `unknown network ${name}; expected one of ${Object.keys(NETWORKS).join(", ")}`,
    );
  }
  return overrideUrl ? { ...base, rpcUrl: overrideUrl } : base;
}

export interface SubmissionResult {
  hash: string;
  status: "SUCCESS" | "FAILED" | "NOT_FOUND";
  ledger?: number;
  feeCharged?: string;
  returnValue?: xdr.ScVal;
  error?: string;
}

export class SorobanClient {
  private readonly server: rpc.Server;

  constructor(
    readonly config: NetworkConfig,
    private readonly source: Keypair,
  ) {
    this.server = new rpc.Server(config.rpcUrl, {
      allowHttp: config.rpcUrl.startsWith("http://"),
    });
  }

  /** Simulate a read-only call and return its return value. */
  async read(call: ContractCall): Promise<xdr.ScVal> {
    // Soroban simulations do not consume a sequence number or require an on-ledger source account.
    const account = new Account(this.source.publicKey(), "0");
    const tx = new TransactionBuilder(account, {
      fee: "1000000",
      networkPassphrase: this.config.passphrase,
    })
      .addOperation(invokeOperation(call))
      .setTimeout(30)
      .build();

    const simulation = await this.server.simulateTransaction(tx);
    if (rpc.Api.isSimulationError(simulation)) {
      throw new Error(`simulation failed: ${simulation.error}`);
    }
    const retval = simulation.result?.retval;
    if (!retval) throw new Error("simulation returned no value");
    return retval;
  }

  /** Current ledger sequence, used to bound authorization expiry. */
  async latestLedger(): Promise<number> {
    const { sequence } = await this.server.getLatestLedger();
    return sequence;
  }

  /**
   * Submit one invocation with pre-signed authorization entries.
   *
   * The source account pays the fee and signs the envelope; the authorization
   * entries carry the vault or worker proof.
   */
  async submit(
    call: ContractCall,
    auth: xdr.SorobanAuthorizationEntry[],
  ): Promise<SubmissionResult> {
    const account = await this.server.getAccount(this.source.publicKey());
    const built = new TransactionBuilder(account, {
      fee: "10000",
      networkPassphrase: this.config.passphrase,
    })
      .addOperation(invokeOperation(call, auth))
      .setTimeout(60)
      .build();

    const prepared = await this.server.prepareTransaction(built);
    prepared.sign(this.source);

    const sent = await this.server.sendTransaction(prepared);
    if (sent.status === "ERROR") {
      return {
        hash: sent.hash,
        status: "FAILED",
        error: JSON.stringify(sent.errorResult ?? sent.status),
      };
    }

    for (let attempt = 0; attempt < 30; attempt += 1) {
      const result = await this.server.getTransaction(sent.hash);
      if (result.status === "SUCCESS") {
        return {
          hash: sent.hash,
          status: "SUCCESS",
          ledger: result.ledger,
          feeCharged: result.resultXdr.feeCharged.toString(),
          returnValue: result.returnValue,
        };
      }
      if (result.status === "FAILED") {
        return {
          hash: sent.hash,
          status: "FAILED",
          ledger: result.ledger,
          error: JSON.stringify(result.resultXdr ?? "transaction failed"),
        };
      }
      await sleep(1000);
    }
    return { hash: sent.hash, status: "NOT_FOUND" };
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** A throwaway account for read-only simulations when no key is configured. */
export function ephemeralSource(): Keypair {
  return Keypair.random();
}

export { Account };
