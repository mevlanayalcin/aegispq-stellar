/**
 * Panel 5 — protocol cost.
 *
 * Measured rows come from `public/data/benchmark.json`, which the cost harness
 * writes after a real testnet run. Until then the panel shows the fixed
 * parameter geometry taken from the SDK constants, labelled as such: byte sizes
 * are a property of the standard, host instruction counts are not.
 */

import { MlDsaLevels, MlDsaSizes } from "@aegispq/sdk";
import { isPendingStatus, useDocument, type BenchmarkDocument } from "../data";
import { formatCount, formatMs } from "../format";
import { Banner, Chip, Mono, Panel } from "../ui";

/** Classical baseline the protocol compares against. */
const ED25519 = { label: "Ed25519", publicKey: 32, signature: 64 };

interface GeometryRow {
  label: string;
  publicKey: number;
  signature: number;
  tag?: number;
}

const GEOMETRY: GeometryRow[] = [
  { label: ED25519.label, publicKey: ED25519.publicKey, signature: ED25519.signature },
  ...MlDsaLevels.map((level) => ({
    label: `ML-DSA-${level.slice(3)}`,
    publicKey: MlDsaSizes[level].publicKey,
    signature: MlDsaSizes[level].signature,
    tag: MlDsaSizes[level].tag,
  })),
];

function wireTotal(row: GeometryRow): number {
  return row.publicKey + row.signature;
}

function versusEd25519(row: GeometryRow): string {
  return `${(row.signature / ED25519.signature).toFixed(1)}x`;
}

interface LocalBenchmarkRow {
  variant: string;
  publicKeyBytes: number;
  signatureBytes: number;
  authEntryBytes: number;
  keygenMsMedian: number;
  signMsMedian: number;
  verifyMsMedian: number;
}

interface LocalBenchmarkDocument {
  schema: string;
  generatedAt: string;
  mode: string;
  iterations: number;
  rows: LocalBenchmarkRow[];
}

export function CostBenchmark() {
  const benchmark = useDocument<BenchmarkDocument>("data/benchmark.json");
  const local = useDocument<LocalBenchmarkDocument>("data/local-benchmark.json");

  const document = benchmark.kind === "ready" ? benchmark.document : null;
  const rows = document?.rows ?? [];
  const pending = document !== null && (isPendingStatus(document.status) || rows.length === 0);

  return (
    <Panel
      index="05"
      title="Protocol Cost Benchmark"
      kicker="What a post-quantum authorization costs in bytes, host CPU instructions and stroops compared with an Ed25519 signature."
    >
      {benchmark.kind === "loading" ? (
        <Banner tone="info" title="Loading">
          Fetching <Mono>data/benchmark.json</Mono>.
        </Banner>
      ) : null}

      {benchmark.kind === "error" ? (
        <Banner tone="bad" title="Benchmark file unreadable">
          {benchmark.message}.
        </Banner>
      ) : null}

      {pending ? (
        <Banner tone="warn" title="Awaiting benchmark run">
          <Mono>data/benchmark.json</Mono> reports status <Mono>{document?.status ?? "unknown"}</Mono>{" "}
          with no measured rows. Instruction counts and fees appear here only after the cost
          harness records them from a testnet run; this panel does not estimate them. The fixed
          parameter geometry below is read from the SDK constants.
        </Banner>
      ) : null}

      {rows.length > 0 ? (
        <div className="table-wrap">
          <table className="data data--wide">
            <thead>
              <tr>
                <th scope="col">Scheme</th>
                <th scope="col">pk</th>
                <th scope="col">sig</th>
                <th scope="col">Host CPU instructions</th>
                <th scope="col">Read</th>
                <th scope="col">Write</th>
                <th scope="col">Fee (stroops)</th>
                <th scope="col">Client sign</th>
                <th scope="col">Client verify</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.label}>
                  <td>{row.label}</td>
                  <td className="num">
                    <Mono>{row.pkBytes} B</Mono>
                  </td>
                  <td className="num">
                    <Mono>{row.sigBytes} B</Mono>
                  </td>
                  <td className="num">
                    <Mono>{formatCount(row.hostCpuInstructions)}</Mono>
                  </td>
                  <td className="num">
                    <Mono>{formatCount(row.readBytes)} B</Mono>
                  </td>
                  <td className="num">
                    <Mono>{formatCount(row.writeBytes)} B</Mono>
                  </td>
                  <td className="num">
                    <Mono>{row.feeStroops}</Mono>
                  </td>
                  <td className="num">
                    <Mono>{formatMs(row.clientSignMs)}</Mono>
                  </td>
                  <td className="num">
                    <Mono>{formatMs(row.clientVerifyMs)}</Mono>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      <div className="readout">
        <div className="row row--between row--wrap">
          <h3 className="subhead">Parameter geometry</h3>
          <div className="row row--wrap">
            <Chip tone="info">FIPS 204</Chip>
            <Chip>wire sizes, not measurements</Chip>
          </div>
        </div>
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th scope="col">Scheme</th>
                <th scope="col">Public key</th>
                <th scope="col">Signature</th>
                <th scope="col">pk + sig</th>
                <th scope="col">Signature vs Ed25519</th>
                <th scope="col">Level tag</th>
              </tr>
            </thead>
            <tbody>
              {GEOMETRY.map((row) => (
                <tr key={row.label}>
                  <td>{row.label}</td>
                  <td className="num">
                    <Mono>{formatCount(row.publicKey)} B</Mono>
                  </td>
                  <td className="num">
                    <Mono>{formatCount(row.signature)} B</Mono>
                  </td>
                  <td className="num">
                    <Mono>{formatCount(wireTotal(row))} B</Mono>
                  </td>
                  <td className="num">
                    <Mono>{versusEd25519(row)}</Mono>
                  </td>
                  <td>
                    {row.tag === undefined ? (
                      <span className="note">not applicable</span>
                    ) : (
                      <Mono>0x{row.tag.toString(16).padStart(2, "0")}</Mono>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="note">
          The level tag is one byte inside the signed message, so a signature made for one
          parameter set cannot be replayed under another. Byte counts are fixed by the standard;
          the fee and instruction columns come only from a recorded run.
        </p>
      </div>

      {local.kind === "ready" ? (
        <div className="readout">
          <div className="row row--between row--wrap">
            <h3 className="subhead">Local harness measurements</h3>
            <div className="row row--wrap">
              <Chip tone="ok">measured</Chip>
              <Chip>{local.document.iterations} iterations</Chip>
              <Chip>{local.document.mode}</Chip>
            </div>
          </div>
          <p className="note">
            <Mono>benches/protocol30-bench.mjs</Mono> generated{" "}
            {local.document.generatedAt}. These are wall-clock client timings and exact XDR
            sizes from this repository, not host instruction counts.
          </p>
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th scope="col">Variant</th>
                  <th scope="col">Public key</th>
                  <th scope="col">Signature</th>
                  <th scope="col">Auth entry</th>
                  <th scope="col">Keygen</th>
                  <th scope="col">Sign</th>
                  <th scope="col">Verify</th>
                </tr>
              </thead>
              <tbody>
                {local.document.rows.map((row) => (
                  <tr key={row.variant}>
                    <td>{row.variant}</td>
                    <td className="num">
                      <Mono>{formatCount(row.publicKeyBytes)} B</Mono>
                    </td>
                    <td className="num">
                      <Mono>{formatCount(row.signatureBytes)} B</Mono>
                    </td>
                    <td className="num">
                      <Mono>{formatCount(row.authEntryBytes)} B</Mono>
                    </td>
                    <td className="num">
                      <Mono>{formatMs(row.keygenMsMedian)}</Mono>
                    </td>
                    <td className="num">
                      <Mono>{formatMs(row.signMsMedian)}</Mono>
                    </td>
                    <td className="num">
                      <Mono>{formatMs(row.verifyMsMedian)}</Mono>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}
    </Panel>
  );
}
