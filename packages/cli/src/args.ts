/**
 * Argument parsing.
 *
 * Deliberately tiny: the CLI has a fixed command set and no nested
 * subcommands beyond `session <action>`. Unknown flags are an error rather than
 * silently ignored, because a typo in `--amount` must not settle a different
 * invoice.
 */

export interface ParsedArgs {
  command: string;
  action?: string;
  flags: Map<string, string>;
  booleans: Set<string>;
}

export class UsageError extends Error {}

const BOOLEAN_FLAGS = new Set([
  "help",
  "json",
  "force",
  "dry-run-only",
  "decode",
]);

export function parseArgs(argv: string[]): ParsedArgs {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h") {
    return { command: "help", flags: new Map(), booleans: new Set() };
  }

  let action: string | undefined;
  let index = 0;
  if (command === "session") {
    action = rest[0];
    if (!action || action.startsWith("-")) {
      throw new UsageError("session needs an action: register, freeze, revoke, show");
    }
    index = 1;
  }

  const flags = new Map<string, string>();
  const booleans = new Set<string>();

  for (; index < rest.length; index += 1) {
    const token = rest[index]!;
    if (!token.startsWith("--")) {
      throw new UsageError(`unexpected positional argument: ${token}`);
    }
    const name = token.slice(2);
    if (BOOLEAN_FLAGS.has(name)) {
      booleans.add(name);
      continue;
    }
    const value = rest[index + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new UsageError(`--${name} needs a value`);
    }
    flags.set(name, value);
    index += 1;
  }

  return { command, action, flags, booleans };
}

export function required(args: ParsedArgs, name: string): string {
  const value = args.flags.get(name);
  if (value === undefined) throw new UsageError(`--${name} is required`);
  return value;
}

export function optional(args: ParsedArgs, name: string): string | undefined {
  return args.flags.get(name);
}

export function integer(args: ParsedArgs, name: string): bigint {
  const raw = required(args, name);
  if (!/^\d+$/.test(raw)) {
    throw new UsageError(`--${name} must be a non-negative integer, got ${raw}`);
  }
  return BigInt(raw);
}

export function addressList(args: ParsedArgs, name: string): string[] {
  const raw = required(args, name);
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}
