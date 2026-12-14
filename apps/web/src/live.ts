/**
 * Live Testnet reads.
 *
 * `SorobanClient.read` fetches the source account's sequence number before it
 * simulates, so it needs an account the ledger already knows about. The
 * dashboard deliberately holds no funded key: a freshly generated
 * `ephemeralSource()` is not on the ledger, and the RPC answers
 * "Account not found".
 *
 * So the SDK path is tried first, because that is the path an operator with a
 * funded key takes, and a read-only simulation against a synthetic sequence-0
 * source is the fallback. Both are pure simulations and neither can change the
 * ledger; the channel that answered is reported in the panel.
 */

import { Account, Address, Operation, TransactionBuilder, rpc, scValToNative, xdr } from "@stellar/stellar-sdk";
import { SorobanClient, ephemeralSource, networkConfig, readCall } from "@aegispq/sdk";

/** Which path produced the value shown in the panel. */
export type ReadChannel = "soroban-client" | "synthetic-simulation";

export interface ContractRead {
  channel: ReadChannel;
  value: xdr.ScVal;
}

export const TESTNET = networkConfig("testnet");

const server = new rpc.Server(TESTNET.rpcUrl);

function simulateWithSyntheticSource(
  source: string,
  contract: string,
  fn: string,
): Promise<rpc.Api.SimulateTransactionResponse> {
  const operation = Operation.invokeHostFunction({
    func: xdr.HostFunction.hostFunctionTypeInvokeContract(
      new xdr.InvokeContractArgs({
        contractAddress: new Address(contract).toScAddress(),
        functionName: fn,
        args: [],
      }),
    ),
    auth: [],
  });
  const transaction = new TransactionBuilder(new Account(source, "0"), {
    fee: "1000000",
    networkPassphrase: TESTNET.passphrase,
  })
    .addOperation(operation)
    .setTimeout(30)
    .build();
  return server.simulateTransaction(transaction);
}

/** Simulate a read-only contract call on testnet. No keys, no writes. */
export async function readContract(contract: string, fn: string): Promise<ContractRead> {
  const source = ephemeralSource();

  try {
    const client = new SorobanClient(TESTNET, source);
    const value = await client.read(readCall({ vault: contract, fn }));
    return { channel: "soroban-client", value };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (!message.includes("Account not found")) throw error;
  }

  const simulation = await simulateWithSyntheticSource(source.publicKey(), contract, fn);
  if (rpc.Api.isSimulationError(simulation)) {
    throw new Error(`simulation failed: ${simulation.error}`);
  }
  const retval = simulation.result?.retval;
  if (!retval) throw new Error("simulation returned no value");
  return { channel: "synthetic-simulation", value: retval };
}

/** Read an integer contract return value as a bigint. */
export function toInteger(value: xdr.ScVal): bigint {
  const native = scValToNative(value) as unknown;
  if (typeof native === "bigint") return native;
  if (typeof native === "number") return BigInt(native);
  if (typeof native === "string" && /^-?\d+$/.test(native)) return BigInt(native);
  throw new Error(`expected an integer return value, got ${typeof native}`);
}
