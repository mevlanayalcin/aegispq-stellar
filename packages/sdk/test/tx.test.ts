import { describe, expect, it } from "vitest";
import {
  Keypair,
  Networks,
  StrKey,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  approveCall,
  authMessage,
  authorizationPayload,
  domainContext,
  keygen,
  networkId,
  settleCall,
  invokeOperation,
  signRootAuthorization,
  verify,
} from "../src/index.js";

const VAULT = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
const MERCHANT = StrKey.encodeContract(new Uint8Array(32).fill(1));
const TOKEN = StrKey.encodeContract(new Uint8Array(32).fill(2));
const WORKER = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 3)).publicKey();
const ML_SEED = new Uint8Array(32).fill(7);
const ED_SEED = new Uint8Array(32).fill(8);
const EXPIRATION = 50_000;

function proofParts(entry: xdr.SorobanAuthorizationEntry): {
  ml: Uint8Array;
  classical: Uint8Array;
  delegates: number;
} {
  const credentials = entry.credentials
    .value as unknown as xdr.SorobanAddressCredentialsWithDelegates;
  const proof = credentials.addressCredentials.signature as xdr.ScValMap;
  const entries = proof.value ?? [];
  const byKey = new Map(
    entries.map((mapEntry) => [
      (mapEntry.key as xdr.ScValSymbol).value,
      mapEntry.val as xdr.ScValVec,
    ]),
  );
  const payload = (name: string): Uint8Array => {
    const value = byKey.get(name);
    if (!value) throw new Error(`missing ${name}`);
    const element = value.value?.[1] as unknown as {
      value?: { value?: Uint8Array };
    };
    const bytes = element.value?.value;
    if (!bytes) throw new Error(`missing ${name} signature`);
    return new Uint8Array(bytes);
  };
  return {
    ml: payload("ml_dsa"),
    classical: payload("classical"),
    delegates: credentials.delegates.length,
  };
}

describe("transaction construction", () => {
  it("builds a settle_invoice invocation with the muxed destination", () => {
    const call = settleCall({
      vault: VAULT,
      worker: WORKER,
      merchant: `WAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAAADTUC`,
      invoiceId: 1n,
      amount: 20_000_000n,
    });
    const operation = invokeOperation(call);
    const body = operation.body as unknown as {
      value: { hostFunction: { value: xdr.InvokeContractArgs } };
    };
    const invoke = body.value.hostFunction.value;
    expect(invoke.functionName.toString()).toBe("settle_invoice");
    expect(invoke.args.length).toBe(4);
    expect(invoke.args[1]?.constructor.name).toBe("ScValAddress");
  });

  it("signs an owner authorization with both factors over the host payload", async () => {
    const pair = keygen("Dsa65", ML_SEED);
    const call = approveCall({
      vault: VAULT,
      merchant: MERCHANT,
      invoiceId: 1n,
      token: TOKEN,
      amount: 20_000_000n,
      deadline: 1_700_086_400n,
      agents: [WORKER],
    });
    const entry = await signRootAuthorization({
      call,
      level: "Dsa65",
      mlDsaSecretKey: pair.secretKey,
      ed25519SecretKey: ED_SEED,
      networkPassphrase: Networks.TESTNET,
      expirationLedger: EXPIRATION,
      nonce: 1234n,
    });

    expect(entry.credentials.type).toBe("sorobanCredentialsAddressWithDelegates");
    const parts = proofParts(entry);
    expect(parts.delegates).toBe(0);

    const payload = authorizationPayload(entry, Networks.TESTNET, EXPIRATION);
    const message = authMessage("Dsa65", payload);
    const context = domainContext({
      networkId: networkId(Networks.TESTNET),
      contractAddress: VAULT,
    });
    expect(verify("Dsa65", parts.ml, message, pair.publicKey, context)).toBe(true);

    const classical = Keypair.fromRawEd25519Seed(Buffer.from(ED_SEED));
    expect(
      classical.verify(Buffer.from(message), Buffer.from(parts.classical)),
    ).toBe(true);
  });

  it("does not let the classical factor be omitted", async () => {
    const pair = keygen("Dsa65", ML_SEED);
    const call = approveCall({
      vault: VAULT,
      merchant: MERCHANT,
      invoiceId: 1n,
      token: TOKEN,
      amount: 20_000_000n,
      deadline: 1_700_086_400n,
      agents: [WORKER],
    });
    const entry = await signRootAuthorization({
      call,
      level: "Dsa65",
      mlDsaSecretKey: pair.secretKey,
      ed25519SecretKey: ED_SEED,
      networkPassphrase: Networks.TESTNET,
      expirationLedger: EXPIRATION,
    });
    expect(proofParts(entry).classical.length).toBe(64);
  });
});
