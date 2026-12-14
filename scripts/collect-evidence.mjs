#!/usr/bin/env node
/**
 * Run the verification commands and record their real output.
 *
 * Nothing is synthesized: every item stores the command that ran and the text
 * that command produced. A missing tool or credential becomes SKIPPED, never
 * PASS. The file is written to evidence/local/verification.json.
 */

import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

const ROOT = resolve(new URL("..", import.meta.url).pathname);
const OUT = resolve(ROOT, "evidence/local/verification.json");
const MAX_OUTPUT = 8000;

function version(command, args = ["--version"]) {
  const result = spawnSync(command, args, { cwd: ROOT, encoding: "utf8" });
  return result.status === 0 ? (result.stdout || result.stderr).trim().split("\n")[0] : "not found";
}

function commit() {
  const result = spawnSync("git", ["rev-parse", "--verify", "HEAD"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  return result.status === 0 ? result.stdout.trim() : "uncommitted-worktree";
}

function sanitizeOutput(text) {
  let cleaned = text.split(ROOT).join(".");
  if (process.env.HOME) {
    cleaned = cleaned.split(process.env.HOME).join("~");
  }
  return cleaned.replace(/\/home\/[A-Za-z0-9_.-]+/g, "~");
}

function run(check, command, args, extra = {}) {
  const started = Date.now();
  const result = spawnSync(command, args, {
    cwd: ROOT,
    encoding: "utf8",
    env: { ...process.env, ...extra.env },
  });
  const output = sanitizeOutput(`${result.stdout ?? ""}${result.stderr ?? ""}`.trim());
  return {
    check,
    status: result.status === 0 ? "PASS" : "FAIL",
    command: [command, ...args].join(" "),
    durationMs: Date.now() - started,
    output:
      output.length > MAX_OUTPUT
        ? `…(${output.length - MAX_OUTPUT} bytes omitted)…\n${output.slice(-MAX_OUTPUT)}`
        : output,
  };
}

function skip(check, command, reason) {
  return { check, status: "SKIPPED", command, durationMs: 0, output: reason };
}

const items = [];
items.push(run("contract tests", "cargo", ["test", "--workspace", "--offline"]));
items.push(
  run("contract clippy", "cargo", [
    "clippy",
    "--workspace",
    "--all-targets",
    "--offline",
    "--",
    "-D",
    "warnings",
  ]),
);
items.push(run("threat matrix", "node", ["tests/threat-matrix.mjs"]));
items.push(run("SDK tests", "npm", ["test", "-w", "@aegispq/sdk"]));
items.push(run("CLI tests", "npm", ["test", "-w", "@aegispq/cli"]));
items.push(run("MCP tests", "npm", ["test", "-w", "@aegispq/mcp"]));
items.push(run("web tests", "npm", ["test", "-w", "@aegispq/web"]));
items.push(run("typecheck", "npm", ["run", "typecheck", "--workspaces", "--if-present"]));
items.push(run("build", "npm", ["run", "build"]));
items.push(run("offline vertical slice", "node", ["tests/vertical-slice.mjs"]));
items.push(
  run("Protocol 30 local cost harness", "node", [
    "benches/protocol30-bench.mjs",
    "--json",
    "evidence/local/bench.json",
  ]),
);

const stellar = spawnSync("stellar", ["--version"], { cwd: ROOT, encoding: "utf8" });
if (stellar.status === 0) {
  for (const crate of ["aegis-vault", "aegis-merchant", "aegis-fleet"]) {
    items.push(
      run(`stellar contract build: ${crate}`, "stellar", [
        "contract",
        "build",
        "--manifest-path",
        `contracts/${crate}/Cargo.toml`,
      ]),
    );
  }
} else {
  items.push(
    skip(
      "stellar contract build",
      "stellar contract build --manifest-path contracts/aegis-vault/Cargo.toml",
      "stellar CLI not on PATH",
    ),
  );
}

items.push(
  run("Testnet proof & benchmark integrity", "node", [
    "scripts/check-testnet-proof.mjs",
    "--offline",
  ]),
);

if (process.env.AEGISPQ_OFFLINE !== "1") {
  const started = Date.now();
  const liveProc = spawnSync("node", ["scripts/check-testnet-proof.mjs", "--live"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  const durationMs = Date.now() - started;
  const output = `${liveProc.stdout || ""}${liveProc.stderr || ""}`.trim();
  const cmd = "node scripts/check-testnet-proof.mjs --live";
  if (liveProc.status === 0) {
    items.push({
      check: "Live Testnet RPC / archival Horizon check",
      command: cmd,
      status: "PASS",
      exitCode: 0,
      durationMs,
      output,
    });
  } else if (liveProc.status === 3) {
    items.push(
      skip(
        "Live Testnet RPC / archival Horizon check",
        cmd,
        output.replace(/^SKIPPED:\s*/, "") || "live Testnet TX retention expired or unreachable",
      ),
    );
  } else {
    items.push({
      check: "Live Testnet RPC / archival Horizon check",
      command: cmd,
      status: "FAIL",
      exitCode: liveProc.status ?? 1,
      durationMs,
      output,
    });
  }
} else {
  items.push(
    skip(
      "Live Testnet RPC / archival Horizon check",
      "node scripts/check-testnet-proof.mjs --live (Soroban RPC getTransaction / Horizon archival fallback on evidence/testnet/proof.json)",
      "skipped in offline mode (AEGISPQ_OFFLINE=1)",
    ),
  );
}

const document = {
  schema: "aegispq.evidence.v1",
  generatedAt: new Date().toISOString(),
  commit: process.env.AEGISPQ_GIT_COMMIT || commit(),
  environment: {
    platform: process.platform,
    node: version("node"),
    npm: version("npm"),
    rustc: version("rustc"),
    cargo: version("cargo"),
    stellar: stellar.status === 0 ? version("stellar") : "not found",
  },
  items,
  notes: [
    "Offline checks and fixtures use Testnet XLM-shaped stroops; live Testnet proof transactions are verified in evidence/testnet/proof.json and checked via Testnet RPC above.",
    "A SKIPPED item is an environment gap, not a pass.",
    "bench.json records local 30-iteration medians and exact XDR sizes; live Protocol 30 Testnet host metrics are in evidence/testnet/benchmark.json.",
  ],
};

mkdirSync(dirname(OUT), { recursive: true });
writeFileSync(OUT, `${JSON.stringify(document, null, 2)}\n`);

const failed = items.filter((item) => item.status === "FAIL").length;
console.log("wrote evidence/local/verification.json");
for (const item of items) console.log(`${item.status.padEnd(8)} ${item.check}`);
console.log(
  `\n${items.filter((item) => item.status === "PASS").length} PASS, ${failed} FAIL, ` +
    `${items.filter((item) => item.status === "SKIPPED").length} SKIPPED`,
);
process.exit(failed === 0 ? 0 : 1);
