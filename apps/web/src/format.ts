/**
 * Amount and label formatting.
 *
 * Stellar amounts are integers in stroops. Every conversion here is exact: a
 * float would round a 25.1234567 XLM invoice, and a rounded invoice amount is a
 * different invoice.
 */

export const STROOPS_PER_UNIT = 10_000_000n;

/** Render stroops as a fixed point decimal with a trimmed fraction. */
export function formatUnits(stroops: bigint): string {
  const negative = stroops < 0n;
  const magnitude = negative ? -stroops : stroops;
  const whole = magnitude / STROOPS_PER_UNIT;
  const fraction = magnitude % STROOPS_PER_UNIT;
  const digits = fraction === 0n ? "" : `.${fraction.toString().padStart(7, "0").replace(/0+$/, "")}`;
  return `${negative ? "-" : ""}${whole.toString()}${digits}`;
}

/**
 * Parse a user typed decimal amount into stroops.
 *
 * Returns `null` for anything that is not a plain non-negative decimal with at
 * most seven fraction digits, so the panels can show "invalid" instead of
 * silently treating a typo as zero.
 */
export function parseUnits(input: string): bigint | null {
  const text = input.trim();
  if (!/^\d{1,19}(\.\d{0,7})?$/.test(text)) return null;
  const [whole, fraction = ""] = text.split(".");
  const padded = `${fraction}0000000`.slice(0, 7);
  return BigInt(whole ?? "0") * STROOPS_PER_UNIT + BigInt(padded);
}

/** Shorten an address or hash for a table cell, keeping both ends readable. */
export function shorten(value: string, head = 8, tail = 6): string {
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

/** Milliseconds with three significant decimals, for benchmark rows. */
export function formatMs(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(3)} s`;
  if (ms >= 1) return `${ms.toFixed(2)} ms`;
  return `${ms.toFixed(3)} ms`;
}

/** Group an instruction count so a seven digit number stays readable. */
export function formatCount(value: number): string {
  return value.toLocaleString("en-US");
}

/** Trim a hex string to the head and tail a reader can compare by eye. */
export function shortenHex(hex: string, chars = 24): string {
  if (hex.length <= chars * 2 + 1) return hex;
  return `${hex.slice(0, chars)}…${hex.slice(-8)}`;
}
