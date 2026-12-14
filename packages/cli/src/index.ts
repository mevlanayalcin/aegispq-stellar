#!/usr/bin/env node
/**
 * aegispq - human operations for an AegisPQ vault.
 *
 * The CLI never prints secret keys. Every command supports `--json` for
 * scripted verification and exits with:
 *   0  allowed / succeeded
 *   1  policy denied / ledger rejected
 *   2  usage error
 *   3  environment or I/O error
 */

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs, UsageError } from "./args.js";
import {
  approve,
  dryRun,
  inspect,
  keygen,
  keystoreInfo,
  muxed,
  receipt,
  revokeInvoice,
  session,
  settle,
  verifyReceipt,
  type CommandResult,
} from "./commands.js";

const HELP_TEXT = `aegispq <command> [flags]

Commands:
  keygen          --out DIR [--level Dsa44|Dsa65|Dsa87] [--force]
  keyinfo         --keystore DIR
  muxed           --contract C... --id N | --decode --address W...
  dry-run         --state FILE --worker G... --merchant C... --invoice N --amount STROOPS [--token C...]
  inspect         --vault C... [--state FILE | --keystore DIR --network testnet]
  receipt         --merchant C... --vault C... --invoice N [--state FILE | --keystore DIR --network testnet]
  verify-receipt  --file bundle.json
  approve         --vault C... --keystore DIR --merchant C... --invoice N --token C... --amount STROOPS --deadline UNIX --agents G...,G...
  session         register|freeze|revoke|show --vault C... --keystore DIR --delegate G... [...]
  settle          --vault C... --keystore DIR --merchant C... --invoice N --amount STROOPS [--dry-run-only]
  revoke-invoice  --vault C... --keystore DIR --merchant C... --invoice N

Flags: --json, --network testnet|futurenet|mainnet|local, --rpc URL
`;

export async function dispatch(argv: string[]): Promise<CommandResult> {
  const parsed = parseArgs(argv);
  switch (parsed.command) {
    case "help":
      return { exitCode: 0, payload: { help: HELP_TEXT }, human: HELP_TEXT.trimEnd() };
    case "keygen":
      return keygen(parsed);
    case "keyinfo":
    case "keystore":
      return keystoreInfo(parsed);
    case "muxed":
      return muxed(parsed);
    case "dry-run":
      return dryRun(parsed);
    case "inspect":
      return inspect(parsed);
    case "receipt":
      return receipt(parsed);
    case "verify-receipt":
      return verifyReceipt(parsed);
    case "settle":
      return settle(parsed);
    case "approve":
      return approve(parsed);
    case "session":
      return session(parsed);
    case "revoke-invoice":
      return revokeInvoice(parsed);
    default:
      throw new UsageError(`unknown command: ${parsed.command}`);
  }
}

async function runCli(): Promise<void> {
  const argv = process.argv.slice(2);
  const wantJson = argv.includes("--json");
  try {
    const result = await dispatch(argv);
    if (wantJson) {
      process.stdout.write(`${JSON.stringify(result.payload, null, 2)}\n`);
    } else {
      process.stdout.write(`${result.human}\n`);
    }
    process.exitCode = result.exitCode;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const code = error instanceof UsageError ? 2 : 3;
    if (wantJson) {
      process.stderr.write(`${JSON.stringify({ error: message, exitCode: code })}\n`);
    } else {
      process.stderr.write(`error: ${message}\n`);
    }
    process.exitCode = code;
  }
}

const isEntrypoint = (() => {
  try {
    const arg1 = process.argv[1];
    if (!arg1) return false;
    return realpathSync(arg1) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isEntrypoint) {
  void runCli();
}
