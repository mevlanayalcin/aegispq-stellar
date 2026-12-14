/**
 * Panel 1 — testnet evidence.
 *
 * Renders exactly what `public/data/proof.json` carries and, independently of
 * that file, can ask the testnet RPC for a vault's live state. The two are
 * deliberately separate: the file is a record of a past run, the RPC call is
 * the current ledger.
 */

import { useEffect, useState } from "react";
import { decodeVaultState, MlDsaLevels } from "@aegispq/sdk";
import type { VaultState } from "@aegispq/sdk";
import { StrKey } from "@stellar/stellar-sdk";
import {
  explorerContract,
  explorerTransaction,
  isPendingStatus,
  useDocument,
  type ProofDocument,
} from "../data";
import { formatUnits, shorten, shortenHex } from "../format";
import { readContract, TESTNET, toInteger, type ReadChannel } from "../live";
import { Banner, Chip, ExternalLink, Field, KeyValues, Mono, Panel, Stat } from "../ui";

type LiveRead =
  | { kind: "idle" }
  | { kind: "reading" }
  | { kind: "ok"; channel: ReadChannel; state: VaultState; remaining: bigint }
  | { kind: "failed"; message: string };

function levelName(index: number): string {
  return MlDsaLevels[index] ?? `level ${index}`;
}

export function ProofExplorer() {
  const proof = useDocument<ProofDocument>("data/proof.json");
  const [vaultAddress, setVaultAddress] = useState("");
  const [live, setLive] = useState<LiveRead>({ kind: "idle" });

  const document = proof.kind === "ready" ? proof.document : null;
  const contracts = Object.entries(document?.contracts ?? {});
  const transactions = document?.transactions ?? [];
  const pending = document === null ? false : isPendingStatus(document.status) || contracts.length === 0;

  // The vault address arrives with the testnet run; offer it as soon as it does
  // without ever overwriting something the operator typed.
  useEffect(() => {
    if (!document) return;
    const vault = Object.entries(document.contracts ?? {}).find(([role]) => role.includes("vault"));
    const address = vault?.[1]?.contractId;
    if (!address) return;
    setVaultAddress((current) => (current === "" ? address : current));
  }, [document]);

  const vaultAddressValid = StrKey.isValidContract(vaultAddress);
  const busy = live.kind === "reading";

  async function queryTestnet() {
    setLive({ kind: "reading" });
    try {
      const stateRead = await readContract(vaultAddress, "get_state");
      const remainingRead = await readContract(vaultAddress, "get_remaining");
      setLive({
        kind: "ok",
        channel: stateRead.channel,
        state: decodeVaultState(stateRead.value),
        remaining: toInteger(remainingRead.value),
      });
    } catch (error) {
      setLive({
        kind: "failed",
        message: error instanceof Error ? error.message : String(error),
      });
    }
  }

  return (
    <Panel
      index="01"
      title="Live Testnet Proof Explorer"
      kicker="Deployed contracts, wasm hashes and transactions, plus a read-only RPC probe of the vault's live state."
    >
      {proof.kind === "loading" ? (
        <Banner tone="info" title="Loading">
          Fetching <Mono>data/proof.json</Mono>.
        </Banner>
      ) : null}

      {proof.kind === "error" ? (
        <Banner tone="bad" title="Evidence file unreadable">
          {proof.message}. The panel stays empty rather than showing a hash it cannot
          substantiate.
        </Banner>
      ) : null}

      {pending ? (
        <Banner tone="warn" title="Awaiting testnet run">
          <Mono>data/proof.json</Mono> reports status{" "}
          <Mono>{document?.status ?? "unknown"}</Mono> with no contract records yet. The deploy
          and settlement scripts fill this file after they run; nothing on this page is
          never filled with an invented hash. The RPC probe below works now if you paste a
          deployed vault address.
        </Banner>
      ) : null}

      {document && !pending ? (
        <div className="row row--between row--wrap">
          <div className="row row--wrap">
            <Chip tone="ok">{document.status}</Chip>
            <Chip tone="info">{document.network ?? "testnet"}</Chip>
            {document.generatedAt ? <Chip>{document.generatedAt}</Chip> : null}
          </div>
          <span className="note">
            {contracts.length} contracts · {transactions.length} transactions
          </span>
        </div>
      ) : null}

      {contracts.length > 0 ? (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th scope="col">Role</th>
                <th scope="col">Contract</th>
                <th scope="col">WASM SHA-256</th>
                <th scope="col">Explorer</th>
              </tr>
            </thead>
            <tbody>
              {contracts.map(([role, record]) => (
                <tr key={role}>
                  <td>
                    <span className="tag">{role}</span>
                    {record.label ? <span className="note"> {record.label}</span> : null}
                  </td>
                  <td>
                    <Mono title={record.contractId}>{shorten(record.contractId, 10, 8)}</Mono>
                  </td>
                  <td>
                    {record.wasmHash ? (
                      <Mono title={record.wasmHash}>{shortenHex(record.wasmHash, 10)}</Mono>
                    ) : (
                      <span className="note">not recorded</span>
                    )}
                  </td>
                  <td>
                    <ExternalLink href={explorerContract(record.contractId)}>contract</ExternalLink>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      {transactions.length > 0 ? (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th scope="col">Transaction</th>
                <th scope="col">Function</th>
                <th scope="col">Ledger</th>
                <th scope="col">Status</th>
                <th scope="col">Hash</th>
              </tr>
            </thead>
            <tbody>
              {transactions.map((transaction) => (
                <tr key={transaction.hash}>
                  <td>{transaction.label ?? "settlement"}</td>
                  <td>
                    <Mono>{transaction.fn ?? "—"}</Mono>
                  </td>
                  <td className="num">
                    <Mono>{transaction.ledger ?? "—"}</Mono>
                  </td>
                  <td>
                    <Chip tone={transaction.status === "SUCCESS" ? "ok" : "neutral"}>
                      {transaction.status ?? "unknown"}
                    </Chip>
                  </td>
                  <td>
                    <ExternalLink href={explorerTransaction(transaction.hash)}>
                      <Mono title={transaction.hash}>{shorten(transaction.hash, 10, 6)}</Mono>
                    </ExternalLink>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      <div className="probe">
        <div className="probe__head">
          <h3 className="subhead">Read-only RPC probe</h3>
          <span className="note">
            <Mono>{TESTNET.rpcUrl}</Mono> · methods <Mono>get_state</Mono>,{" "}
            <Mono>get_remaining</Mono>
          </span>
        </div>

        <div className="controls controls--probe">
          <Field
            label="Vault contract"
            hint={vaultAddress === "" ? "paste the deployed C... address" : vaultAddressValid ? "valid contract address" : "not a valid C... address"}
          >
            <input
              className="input"
              value={vaultAddress}
              spellCheck={false}
              placeholder="C..."
              onChange={(event) => {
                setVaultAddress(event.target.value.trim());
                setLive({ kind: "idle" });
              }}
            />
          </Field>
          <button
            type="button"
            className="button"
            disabled={!vaultAddressValid || busy}
            onClick={() => {
              void queryTestnet();
            }}
          >
            {busy ? "Querying…" : "Query Live Testnet RPC"}
          </button>
        </div>

        {live.kind === "failed" ? (
          <Banner tone="bad" title="RPC call rejected">
            {live.message}
          </Banner>
        ) : null}

        {live.kind === "ok" ? (
          <div className="readout">
            <div className="row row--between row--wrap">
              <div className="row row--wrap">
                <Chip tone="ok">ledger read</Chip>
                <Chip tone="info">
                  {live.channel === "soroban-client" ? "SorobanClient" : "simulation fallback"}
                </Chip>
              </div>
              <span className="note">
                root key <Mono>{levelName(live.state.rootLevel)}</Mono>
              </span>
            </div>
            <div className="stats">
              <Stat label="Budget" value={<Mono>{formatUnits(live.state.budget)} XLM</Mono>} />
              <Stat label="Spent" value={<Mono>{formatUnits(live.state.spent)} XLM</Mono>} />
              <Stat
                label="Remaining"
                value={<Mono>{formatUnits(live.remaining)} XLM</Mono>}
                tone={live.remaining > 0n ? "ok" : "bad"}
              />
              <Stat
                label="High-value threshold"
                value={<Mono>{formatUnits(live.state.highValueThreshold)} XLM</Mono>}
              />
            </div>
            <KeyValues
              rows={[
                { label: "Token", value: <Mono title={live.state.token}>{live.state.token}</Mono> },
                { label: "Ledger", value: <Mono>{live.state.ledgerSequence}</Mono> },
                {
                  label: "Ledger time",
                  value: <Mono>{new Date(Number(live.state.ledgerTimestamp) * 1000).toISOString()}</Mono>,
                },
              ]}
            />
          </div>
        ) : null}
      </div>
    </Panel>
  );
}
