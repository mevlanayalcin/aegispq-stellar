#!/usr/bin/env node
/**
 * Cross-check docs/THREAT_MODEL.md against the Rust test functions.
 *
 * A matrix row that names a test which does not exist is worse than no matrix:
 * it looks verified. This script fails on that case.
 */

import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const ROOT = new URL("..", import.meta.url).pathname;
const MATRIX = join(ROOT, "docs/THREAT_MODEL.md");
const CONTRACTS = join(ROOT, "contracts");

function walk(directory) {
  const files = [];
  for (const entry of readdirSync(directory)) {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) files.push(...walk(path));
    else if (path.endsWith(".rs")) files.push(path);
  }
  return files;
}

const rust = walk(CONTRACTS)
  .map((file) => readFileSync(file, "utf8"))
  .join("\n");

const matrix = readFileSync(MATRIX, "utf8");
// Only the numbered table, not the vertical-slice prose below it.
const table = matrix.split("## Vertical slice")[0];
const ids = [...table.matchAll(/`((?:test_|proptest_)[a-z0-9_]+)`/g)].map(
  (match) => match[1],
);
const unique = [...new Set(ids)];

const missing = unique.filter(
  (id) => !rust.includes(`fn ${id}(`) && !rust.includes(`fn ${id} `),
);

for (const id of unique) {
  const found = !missing.includes(id);
  console.log(`${found ? "PASS" : "FAIL"}  ${id}`);
}
console.log(`\n${unique.length} matrix IDs, ${missing.length} missing`);

const vertical = [
  "one_invoice_two_workers_one_debit",
  "delegated_duplicate_rejected_across_two_independent_workers",
  "failed_transfer_leaves_budget_and_payable_state_unchanged",
  "reapproval_cannot_reset_paid_state",
  "revoke_before_settlement_blocks_the_signed_request",
  "test_muxed_none_and_max_are_distinct_invoices",
];
const verticalMissing = vertical.filter(
  (id) => !rust.includes(`fn ${id}(`),
);
for (const id of vertical) {
  console.log(`${verticalMissing.includes(id) ? "FAIL" : "PASS"}  ${id}`);
}
console.log(`\n${vertical.length} vertical-slice IDs, ${verticalMissing.length} missing`);

if (unique.length !== 21) {
  console.error(`expected 21 threat-model rows, found ${unique.length}`);
  process.exit(1);
}
if (missing.length > 0 || verticalMissing.length > 0) process.exit(1);
