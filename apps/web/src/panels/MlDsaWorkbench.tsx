/**
 * Panel 2 — FIPS 204 workbench.
 *
 * Runs the same ML-DSA primitives as the vault, in this tab, and reports what
 * the browser actually did: wall-clock milliseconds and real byte lengths. The
 * negative controls are the point of the panel: a signature bound to vault v1
 * must not verify under vault v2, over a different message, or with the context
 * stripped.
 */

import { useState } from "react";
import {
  MlDsaLevels,
  MlDsaSizes,
  authMessage,
  domainContext,
  keygen,
  networkId,
  sha256,
  sign,
  te,
  toHex,
  verify,
} from "@aegispq/sdk";
import type { MlDsaLevel } from "@aegispq/sdk";
import { Networks } from "@stellar/stellar-sdk";
import { DEMO_INVOICE_ID, DEMO_VAULT_V1, DEMO_VAULT_V2, WORKER_A } from "../demo";
import { formatMs, shortenHex } from "../format";
import { Banner, Chip, Mono, Panel, Segmented, Stat, Toggle } from "../ui";

const NETWORK_ID = networkId(Networks.TESTNET);

const INTENT = [
  "aegispq.settle",
  `vault=${DEMO_VAULT_V1}`,
  `worker=${WORKER_A}`,
  `invoice=${DEMO_INVOICE_ID.toString()}`,
  "amount=250000000",
].join("|");

interface Control {
  label: string;
  detail: string;
  accepted: boolean;
}

interface Run {
  level: MlDsaLevel;
  keygenMs: number;
  signMs: number;
  verifyMs: number;
  publicKey: string;
  secretKeyBytes: number;
  signature: string;
  context: string;
  message: string;
  payload: string;
  controls: Control[];
  sizesMatch: boolean;
}

type State =
  | { kind: "idle" }
  | { kind: "running" }
  | { kind: "ok"; run: Run }
  | { kind: "failed"; message: string };

function nextPaint(): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, 16);
  });
}

export function MlDsaWorkbench() {
  const [level, setLevel] = useState<MlDsaLevel>("Dsa65");
  const [deterministic, setDeterministic] = useState(true);
  const [state, setState] = useState<State>({ kind: "idle" });

  const expected = MlDsaSizes[level];

  async function run() {
    setState({ kind: "running" });
    await nextPaint();
    try {
      const payload = sha256(te(INTENT));
      const message = authMessage(level, payload);
      const context = domainContext({ networkId: NETWORK_ID, contractAddress: DEMO_VAULT_V1 });
      const foreignContext = domainContext({
        networkId: NETWORK_ID,
        contractAddress: DEMO_VAULT_V2,
      });

      const keygenStart = performance.now();
      const pair = deterministic ? keygen(level, sha256(te(`aegispq.workbench:${level}`))) : keygen(level);
      const keygenMs = performance.now() - keygenStart;

      const signStart = performance.now();
      const signature = sign(level, message, pair.secretKey, context);
      const signMs = performance.now() - signStart;

      const verifyStart = performance.now();
      const valid = verify(level, signature, message, pair.publicKey, context);
      const verifyMs = performance.now() - verifyStart;

      const tampered = Uint8Array.from(message);
      tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 0x01;
      const unseparated = sign(level, message, pair.secretKey, new Uint8Array(0));
      const foreignKey = keygen(level, sha256(te("aegispq.workbench:foreign")));

      const sizes = MlDsaSizes[level];
      setState({
        kind: "ok",
        run: {
          level,
          keygenMs,
          signMs,
          verifyMs,
          publicKey: toHex(pair.publicKey),
          secretKeyBytes: pair.secretKey.length,
          signature: toHex(signature),
          context: toHex(context),
          message: toHex(message),
          payload: toHex(payload),
          sizesMatch:
            pair.publicKey.length === sizes.publicKey &&
            pair.secretKey.length === sizes.secretKey &&
            signature.length === sizes.signature,
          controls: [
            {
              label: "same vault, same message",
              detail: "context = sha256(networkId ‖ vault v1 ‖ \"AegisPQ:v1\")",
              accepted: valid,
            },
            {
              label: "cross-vault replay",
              detail: "same signature, context rebuilt for vault v2",
              accepted: verify(level, signature, message, pair.publicKey, foreignContext),
            },
            {
              label: "tampered message",
              detail: "last message byte flipped, correct context",
              accepted: verify(level, signature, tampered, pair.publicKey, context),
            },
            {
              label: "context stripped",
              detail: "signature made with an empty context, verified under the vault context",
              accepted: verify(level, unseparated, message, pair.publicKey, context),
            },
            {
              label: "foreign key",
              detail: "signature checked against a second keypair",
              accepted: verify(level, signature, message, foreignKey.publicKey, context),
            },
          ],
        },
      });
    } catch (error) {
      setState({
        kind: "failed",
        message: error instanceof Error ? error.message : String(error),
      });
    }
  }

  const busy = state.kind === "running";

  return (
    <Panel
      index="02"
      title="FIPS 204 ML-DSA Workbench"
      kicker="Key generation, signing and verification executed in this browser over a domain-separated vault context."
    >
      <div className="controls">
        <Segmented
          label="Parameter set"
          value={level}
          options={MlDsaLevels.map((name) => ({ value: name, label: name }))}
          onChange={(next) => {
            setLevel(next);
            setState({ kind: "idle" });
          }}
        />
        <Toggle
          label="Deterministic seed"
          hint="32-byte seed from sha256(level), so the same key and signature recur across reloads"
          checked={deterministic}
          onChange={(next) => {
            setDeterministic(next);
            setState({ kind: "idle" });
          }}
        />
        <button type="button" className="button" disabled={busy} onClick={() => void run()}>
          {busy ? "Computing…" : "Keygen + sign + verify"}
        </button>
      </div>

      <div className="stats">
        <Stat label="Public key" value={<Mono>{expected.publicKey} B</Mono>} />
        <Stat label="Secret key" value={<Mono>{expected.secretKey} B</Mono>} />
        <Stat label="Signature" value={<Mono>{expected.signature} B</Mono>} />
        <Stat label="Context" value={<Mono>32 B</Mono>} />
      </div>

      {state.kind === "failed" ? (
        <Banner tone="bad" title="Computation failed">
          {state.message}
        </Banner>
      ) : null}

      {state.kind === "ok" ? (
        <div className="readout">
          <div className="row row--between row--wrap">
            <div className="row row--wrap">
              <Chip tone="ok">{state.run.level}</Chip>
              <Chip tone={state.run.sizesMatch ? "ok" : "bad"}>
                {state.run.sizesMatch ? "sizes match MlDsaSizes" : "size mismatch"}
              </Chip>
              <Chip tone="info">in-browser execution</Chip>
            </div>
            <span className="note">measured on this device, this tab</span>
          </div>

          <div className="stats stats--four">
            <Stat label="Keygen" value={<Mono>{formatMs(state.run.keygenMs)}</Mono>} />
            <Stat label="Sign" value={<Mono>{formatMs(state.run.signMs)}</Mono>} />
            <Stat label="Verify" value={<Mono>{formatMs(state.run.verifyMs)}</Mono>} />
            <Stat
              label="Signature bytes"
              value={<Mono>{state.run.signature.length / 2} B</Mono>}
            />
          </div>

          <div className="hexlist">
            <div className="hexlist__row">
              <span className="hexlist__label">context</span>
              <Mono title={state.run.context}>{shortenHex(state.run.context, 20)}</Mono>
            </div>
            <div className="hexlist__row">
              <span className="hexlist__label">payload</span>
              <Mono title={state.run.payload}>{shortenHex(state.run.payload, 20)}</Mono>
            </div>
            <div className="hexlist__row">
              <span className="hexlist__label">message</span>
              <Mono title={state.run.message}>{shortenHex(state.run.message, 20)}</Mono>
            </div>
            <div className="hexlist__row">
              <span className="hexlist__label">public key</span>
              <Mono title={state.run.publicKey}>{shortenHex(state.run.publicKey, 20)}</Mono>
            </div>
            <div className="hexlist__row">
              <span className="hexlist__label">signature</span>
              <Mono title={state.run.signature}>{shortenHex(state.run.signature, 20)}</Mono>
            </div>
          </div>

          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th scope="col">Verification</th>
                  <th scope="col">Construction</th>
                  <th scope="col">Result</th>
                </tr>
              </thead>
              <tbody>
                {state.run.controls.map((control, index) => {
                  const expectedAccept = index === 0;
                  const correct = control.accepted === expectedAccept;
                  return (
                    <tr key={control.label}>
                      <td>{control.label}</td>
                      <td>
                        <span className="note">{control.detail}</span>
                      </td>
                      <td>
                        <Chip tone={control.accepted ? "ok" : "bad"}>
                          {control.accepted ? "accepted" : "rejected"}
                        </Chip>
                        {correct ? null : <span className="note"> unexpected</span>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}
    </Panel>
  );
}
