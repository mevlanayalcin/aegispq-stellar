/**
 * Local keystore directory handling.
 *
 * Each role sits in its own 0600 file (`root.json`, `cosigner.json`,
 * `worker.json`) so the root ML-DSA key can stay offline while the agent worker
 * key is handed to a runtime or MCP server.
 */

import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { Keypair } from "@stellar/stellar-sdk";
import {
  fromHex,
  keygen,
  MlDsaLevels,
  toHex,
  type MlDsaLevel,
} from "@aegispq/sdk";

interface RootKeyFile {
  schema: "aegispq.root.v1";
  level: MlDsaLevel;
  publicKey: string;
  secretKey: string;
}

interface Ed25519KeyFile {
  schema: "aegispq.ed25519.v1";
  publicKey: string;
  secretKey: string;
}

export interface KeystoreSummary {
  directory: string;
  rootLevel: MlDsaLevel;
  rootPublicKey: string;
  cosignerPublicKey: string;
  workerPublicKey: string;
}

export interface LoadedRootKey {
  level: MlDsaLevel;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

function writeSecretJson(path: string, value: unknown): void {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  chmodSync(path, 0o600);
}

function readJsonFile<T>(path: string, label: string): T {
  if (!existsSync(path)) {
    throw new Error(`${label} not found: ${path}`);
  }
  return JSON.parse(readFileSync(path, "utf8")) as T;
}

export function generateKeystore(params: {
  directory: string;
  level: MlDsaLevel;
  seed?: Uint8Array;
}): KeystoreSummary {
  if (!MlDsaLevels.includes(params.level)) {
    throw new Error(`unsupported ML-DSA level: ${String(params.level)}`);
  }
  mkdirSync(params.directory, { recursive: true, mode: 0o700 });

  const root = keygen(params.level, params.seed);
  const cosigner = Keypair.random();
  const worker = Keypair.random();

  const rootPublicKey = toHex(root.publicKey);
  const cosignerPublicKey = cosigner.publicKey();
  const workerPublicKey = worker.publicKey();

  const rootDoc: RootKeyFile = {
    schema: "aegispq.root.v1",
    level: params.level,
    publicKey: rootPublicKey,
    secretKey: toHex(root.secretKey),
  };
  const cosignerDoc: Ed25519KeyFile = {
    schema: "aegispq.ed25519.v1",
    publicKey: cosignerPublicKey,
    secretKey: toHex(new Uint8Array(cosigner.rawSecretKey())),
  };
  const workerDoc: Ed25519KeyFile = {
    schema: "aegispq.ed25519.v1",
    publicKey: workerPublicKey,
    secretKey: toHex(new Uint8Array(worker.rawSecretKey())),
  };

  writeSecretJson(join(params.directory, "root.json"), rootDoc);
  writeSecretJson(join(params.directory, "cosigner.json"), cosignerDoc);
  writeSecretJson(join(params.directory, "worker.json"), workerDoc);

  return {
    directory: params.directory,
    rootLevel: params.level,
    rootPublicKey,
    cosignerPublicKey,
    workerPublicKey,
  };
}

export function describeKeystore(directory: string): KeystoreSummary {
  const root = readJsonFile<RootKeyFile>(join(directory, "root.json"), "root keystore");
  const cosigner = readJsonFile<Ed25519KeyFile>(
    join(directory, "cosigner.json"),
    "cosigner keystore",
  );
  const worker = readJsonFile<Ed25519KeyFile>(
    join(directory, "worker.json"),
    "worker keystore",
  );
  if (!MlDsaLevels.includes(root.level)) {
    throw new Error(`unknown ML-DSA level in keystore: ${String(root.level)}`);
  }
  return {
    directory,
    rootLevel: root.level,
    rootPublicKey: root.publicKey,
    cosignerPublicKey: cosigner.publicKey,
    workerPublicKey: worker.publicKey,
  };
}

export function loadRoot(directory: string): LoadedRootKey {
  const root = readJsonFile<RootKeyFile>(join(directory, "root.json"), "root keystore");
  if (!MlDsaLevels.includes(root.level)) {
    throw new Error(`unknown ML-DSA level in keystore: ${String(root.level)}`);
  }
  return {
    level: root.level,
    publicKey: fromHex(root.publicKey),
    secretKey: fromHex(root.secretKey),
  };
}

function loadEd25519Role(directory: string, filename: string, label: string): Keypair {
  const file = readJsonFile<Ed25519KeyFile>(join(directory, filename), label);
  return Keypair.fromRawEd25519Seed(Buffer.from(fromHex(file.secretKey)));
}

export function loadCosigner(directory: string): Keypair {
  return loadEd25519Role(directory, "cosigner.json", "cosigner keystore");
}

export function loadWorker(directory: string): Keypair {
  return loadEd25519Role(directory, "worker.json", "worker keystore");
}
