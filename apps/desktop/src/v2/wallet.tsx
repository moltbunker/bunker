import { type CSSProperties, useCallback } from "react";
import { Btn, Head, Ic, NotYet, Screen, Sheet, St, Table, unknown, Warn } from "./kit";
import type { PageProps } from "./view";
// The quick wallet is one of the first-run screens and shares their layout.
import "./first-run.css";
import "./wallet.css";

// The wallet screens. This version has no wallet: no balance, no address
// and no payment. Every figure reads as unknown and no table has a row.

const right = { display: "block", textAlign: "right" } as const;

function Purse({ colour, label }: { colour: string; label: string }) {
  return (
    <div>
      <b>{unknown}</b>
      <span className="key" style={{ "--c": colour, fontSize: 13 } as CSSProperties}>{label}</span>
    </div>
  );
}

function AddMoney({ close }: { close: () => void }) {
  return (
    <Sheet label="Add money" title="Add money" close={close}
      text="BUNKER, USDC or ETH on Base. Tokens sent on another network may be lost."
      actions={<><Btn label="Done" onClick={close} /><Btn label="Copy address" icon="copy" kind="go" soon /></>}>
      <NotYet>There’s no wallet yet, so there’s no address and nothing here is live. Don’t send anything.</NotYet>
      <p style={{ fontSize: 28, lineHeight: "36px", fontWeight: 700, letterSpacing: "-.02em", marginTop: 16 }}>No address yet</p>
    </Sheet>
  );
}

function Quick({ go }: Pick<PageProps, "go">) {
  return (
    <Screen id="quick" full>
      <div className="first recovery">
        <div className="first-cols">
          <div>
            <h1>Send some BUNKER.<br />Start right away.</h1>
            <p className="lead">This Mac hasn’t made you a wallet yet. No signup and no card.</p>
            <NotYet>The quick wallet isn’t switched on yet. There’s no address to send to, and nothing on this screen is live.</NotYet>
            <ul className="done roomy">
              <li><Ic name="coins" /><span><b>BUNKER, USDC or ETH</b> on Base. On another network it may be lost.</span><span /></li>
              <li><Ic name="check" /><span><b>Network fees are on us.</b> You don’t need ETH to start.</span><span /></li>
            </ul>
            <Warn>The wallet lives only on this Mac. If you lose the Mac, you lose the wallet. Make a recovery kit before it holds more than $20.</Warn>
            <div className="row" style={{ marginTop: 26 }}>
              <Btn label="Copy address" icon="copy" kind="go big" soon />
              <Btn label="Make a recovery kit" icon="shield-check" kind="big" onClick={() => go("kit")} />
              <Btn label="Connect my own wallet" icon="link-2" kind="big" soon />
            </div>
          </div>
          <div className="plate">
            <div className="qr none" role="img" aria-label="No address to scan yet" />
            <p className="code" style={{ marginTop: 16 }}>No address yet</p>
            <p className="soft" style={{ marginTop: 10 }}><St kind="wait" label="No wallet yet" /></p>
            <div style={{ marginTop: 18 }}><Btn label="Look around first" onClick={() => go("home")} /></div>
          </div>
        </div>
      </div>
      <div className="window-drag" />
    </Screen>
  );
}

export function WalletPage({ screen, go }: PageProps) {
  const close = useCallback(() => go("wallet"), [go]);
  if (screen === "quick") return <Quick go={go} />;
  return (
    <Screen id={screen}>
      <Head title={<span className="big"><span aria-hidden="true">{unknown}</span><span className="unseen">Wallet, balance not known</span></span>}
        text="No wallet yet. No BUNKER and no address on Base."
        actions={<><Btn label="Add money" icon="arrow-down-left" onClick={() => go("receive")} /><Btn label="Send" icon="arrow-up-right" soon /></>} />
      <div className="body" style={{ paddingTop: 0 }}>
        <div style={{ marginTop: 22 }}>
          <NotYet>The wallet isn’t switched on yet. There’s no balance, address or payment, and nothing on this screen is live.</NotYet>
        </div>
        <div className="split-bar" aria-hidden="true"><i style={{ "--c": "var(--quiet)", flex: 1 } as CSSProperties} /></div>
        <div className="purse">
          <Purse colour="var(--ink)" label="Available" />
          <Purse colour="var(--move)" label="Staked" />
          <Purse colour="var(--edge)" label="Reserved for your agents" />
        </div>
        <div className="half" style={{ marginTop: 44 }}>
          <section>
            <h2 style={{ marginBottom: 6 }}>Activity</h2>
            <Table head={["When", "What", <span key="amount" style={right}>BUNKER</span>]} rows={[]} empty="Nothing yet" />
          </section>
          <section>
            <h2 style={{ marginBottom: 6 }}>Reserved runtime</h2>
            <Table head={["Agent", "Ends", <span key="amount" style={right}>In escrow</span>]} rows={[]} empty="None yet" />
            <p className="soft" style={{ marginTop: 12, maxWidth: "42ch" }}>
              Hosts are paid as they keep your agents alive. Whatever they don’t earn comes back to you.
            </p>
          </section>
        </div>
      </div>
      {screen === "receive" && <AddMoney close={close} />}
    </Screen>
  );
}
