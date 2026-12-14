/**
 * Dashboard shell.
 *
 * Five panels, each one runnable on its own: the testnet record, the signature
 * workbench, the settlement policy, the muxed address router and the cost
 * comparison. No wallet is connected and nothing here signs for the ledger.
 */

import { PROTOCOL_TAG } from "@aegispq/sdk";
import { ProofExplorer } from "./panels/ProofExplorer";
import { MlDsaWorkbench } from "./panels/MlDsaWorkbench";
import { FailoverSimulator } from "./panels/FailoverSimulator";
import { MuxedRouter } from "./panels/MuxedRouter";
import { CostBenchmark } from "./panels/CostBenchmark";
import { TESTNET } from "./live";
import { Banner, Chip, Mono } from "./ui";

export default function App() {
  return (
    <div className="shell">
      <header className="masthead">
        <div className="masthead__brand">
          <span className="masthead__mark" aria-hidden="true" />
          <div>
            <h1 className="masthead__title">AegisPQ</h1>
            <p className="masthead__tagline">
              Post-quantum bounded agent settlement on Stellar
            </p>
          </div>
        </div>

        <div className="masthead__meta">
          <div className="row row--wrap">
            <Chip tone="ok">{TESTNET.name}</Chip>
            <Chip tone="info">FIPS 204 ML-DSA</Chip>
            <Chip>CAP-71 sessions</Chip>
            <Chip>CAP-84 muxed</Chip>
            <Chip>CAP-85 shared executables</Chip>
          </div>
          <div className="masthead__strip">
            <span>
              protocol <Mono>{PROTOCOL_TAG}</Mono>
            </span>
            <span>
              rpc <Mono>{TESTNET.rpcUrl.replace("https://", "")}</Mono>
            </span>
            <span>no wallet connected · key generation stays local</span>
          </div>
        </div>
      </header>

      <main className="stack">
        <Banner tone="warn" title="Testnet only">
          Every amount in this app is <Mono>Testnet XLM</Mono> in stroops. Testnet XLM has no
          market value. No wallet is connected, no key leaves this tab, and nothing here submits a
          transaction.
        </Banner>
        <ProofExplorer />
        <MlDsaWorkbench />
        <FailoverSimulator />
        <MuxedRouter />
        <CostBenchmark />
      </main>

      <footer className="colophon">
        <span>
          One invoice, two workers, one debit. Root authorization is ML-DSA over a context bound to
          the network, the vault address and the protocol version.
        </span>
        <span className="colophon__meta">
          MIT · @mevlanayalcin · static build, no backend
        </span>
      </footer>
    </div>
  );
}
