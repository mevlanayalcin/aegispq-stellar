/**
 * Panel 4 — CAP-84 muxed contract addresses.
 *
 * The multiplexed id is part of the address, not metadata attached to it. This
 * panel encodes and decodes real `W...` strings, and shows the comparison the
 * vault performs: `(address, id)` never equals `(address, None)`.
 */

import { useMemo, useState } from "react";
import {
  VaultError,
  decodeMuxedContract,
  encodeMuxedContract,
  muxedAccountKey,
  sameMuxed,
} from "@aegispq/sdk";
import { StrKey } from "@stellar/stellar-sdk";
import { DEMO_VAULT_V1, DEMO_INVOICE_ID } from "../demo";
import { shorten } from "../format";
import { Banner, Chip, Field, Mono, Panel } from "../ui";

const U64_MAX = 2n ** 64n - 1n;

const SAMPLE_IDS = [0n, 1n, DEMO_INVOICE_ID, U64_MAX] as const;

function idLabel(id: bigint): string {
  return id === U64_MAX ? "u64::MAX" : id.toString();
}

type Decode =
  | { kind: "empty" }
  | { kind: "ok"; contract: string; id: bigint }
  | { kind: "error"; message: string };

export function MuxedRouter() {
  const [contract, setContract] = useState(DEMO_VAULT_V1);
  const [pasted, setPasted] = useState("");

  const contractValid = StrKey.isValidContract(contract);

  const rows = useMemo(() => {
    if (!contractValid) return [];
    return SAMPLE_IDS.map((id) => {
      const address = encodeMuxedContract(contract, id);
      const decoded = decodeMuxedContract(address);
      return {
        id,
        address,
        roundtrip: decoded.contract === contract && decoded.id === id,
        storageKey: muxedAccountKey(contract, id),
      };
    });
  }, [contract, contractValid]);

  const decodedPasted: Decode = useMemo(() => {
    if (pasted.trim() === "") return { kind: "empty" };
    try {
      const value = decodeMuxedContract(pasted.trim());
      return { kind: "ok", contract: value.contract, id: value.id };
    } catch (error) {
      return {
        kind: "error",
        message: error instanceof Error ? error.message : String(error),
      };
    }
  }, [pasted]);

  // The two destinations the vault must never conflate.
  const noneAndZeroDiffer = !sameMuxed(
    { address: contract, id: null },
    { address: contract, id: 0n },
  );

  return (
    <Panel
      index="04"
      title="CAP-84 Muxed Address Router"
      kicker="A W... address carries the invoice id inside itself, so the destination of a deposit is the pair (vault, id)."
    >
      <div className="controls">
        <Field
          label="Vault contract"
          hint={
            contractValid
              ? "valid contract address; the demo vault is derived from a label"
              : "not a valid C... address"
          }
        >
          <input
            className="input"
            value={contract}
            spellCheck={false}
            onChange={(event) => setContract(event.target.value.trim())}
          />
        </Field>
        <button
          type="button"
          className="button button--quiet"
          onClick={() => setContract(DEMO_VAULT_V1)}
        >
          Use demo vault
        </button>
      </div>

      {contractValid ? (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th scope="col">invoice id</th>
                <th scope="col">Muxed destination</th>
                <th scope="col">Vault storage key</th>
                <th scope="col">Round-trip</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.storageKey}>
                  <td className="num">
                    <Mono>{idLabel(row.id)}</Mono>
                  </td>
                  <td>
                    <Mono title={row.address}>{shorten(row.address, 12, 10)}</Mono>
                  </td>
                  <td>
                    <Mono>{shorten(row.storageKey, 10, 8)}</Mono>
                  </td>
                  <td>
                    <Chip tone={row.roundtrip ? "ok" : "bad"}>
                      {row.roundtrip ? "decodes to id" : "mismatch"}
                    </Chip>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <Banner tone="warn" title="Contract address rejected">
          A muxed address wraps a contract, so the base address must be a valid `C...` StrKey
          before anything can be encoded.
        </Banner>
      )}

      <div className="callout">
        <div className="callout__head">
          <h3 className="subhead">Why Some(0) is not None</h3>
          <Chip tone={noneAndZeroDiffer ? "ok" : "bad"}>
            sameMuxed(vault, None) vs (vault, 0) = {noneAndZeroDiffer ? "false" : "true"}
          </Chip>
        </div>
        <p className="callout__body">
          The base contract address is the `None` destination and has no `W...` form at all.
          `Some(0)` is a different destination with its own storage key, so a credit sent to
          `Some(0)` can never be read as a credit to `None`. The vault's transfer path requires an
          id, and refuses a transfer without one with{" "}
          <Mono>
            MuxedIdRequired ({VaultError.MuxedIdRequired})
          </Mono>
          ; an id that disagrees with the invoice is{" "}
          <Mono>
            MuxedIdMismatch ({VaultError.MuxedIdMismatch})
          </Mono>
          .
        </p>
      </div>

      <div className="probe">
        <div className="probe__head">
          <h3 className="subhead">Decode a W... address</h3>
          <span className="note">paste any muxed contract address to split it back into a contract and an id</span>
        </div>
        <div className="controls controls--probe">
          <Field label="Muxed address" hint="W...">
            <input
              className="input"
              value={pasted}
              spellCheck={false}
              placeholder="W..."
              onChange={(event) => setPasted(event.target.value.trim())}
            />
          </Field>
        </div>

        {decodedPasted.kind === "error" ? (
          <Banner tone="bad" title="Not a muxed contract address">
            {decodedPasted.message}
          </Banner>
        ) : null}

        {decodedPasted.kind === "ok" ? (
          <div className="readout">
            <div className="row row--wrap">
              <Chip tone="ok">decoded</Chip>
              <Chip tone="info">id {idLabel(decodedPasted.id)}</Chip>
            </div>
            <dl className="kv">
              <div className="kv__row">
                <dt className="kv__key">Contract</dt>
                <dd className="kv__value">
                  <Mono title={decodedPasted.contract}>{decodedPasted.contract}</Mono>
                </dd>
              </div>
              <div className="kv__row">
                <dt className="kv__key">Multiplexed id</dt>
                <dd className="kv__value">
                  <Mono>{decodedPasted.id.toString()}</Mono>
                </dd>
              </div>
              <div className="kv__row">
                <dt className="kv__key">Vault storage key</dt>
                <dd className="kv__value">
                  <Mono>{muxedAccountKey(decodedPasted.contract, decodedPasted.id)}</Mono>
                </dd>
              </div>
            </dl>
          </div>
        ) : null}
      </div>
    </Panel>
  );
}
