import { type CSSProperties, useCallback, useEffect, useRef, useState } from "react";
import { Btn, CopyBtn, Head, Ic, NotYet, Screen, Seg, Sheet, St, Table, unknown, Warn } from "./kit";
import { OwnerButton, OwnerStatus, ownerNodeStart, useOwnerAction } from "./owner-actions";
import { StartDaemon } from "./settings";
import type { PrivateCall } from "../private-bridge";
import type { LocalPurchase } from "../purchase-bridge";
import type { LocalOrder, LocalWallet } from "../wallet-bridge";
import { PurchaseActions, PurchaseSheet, usePurchase } from "./wallet-purchase";
import type { PageProps } from "./view";
// The quick wallet is one of the first-run screens and shares their layout.
import "./first-run.css";
import "./wallet.css";

// A disposable wallet is visible only while its explicitly selected
// daemon is online. No signing material or transaction enters this window.
export function bunkerAmount(wei: string) {
  const digits = wei.padStart(19, "0");
  const fraction = digits.slice(-18).replace(/0+$/, "");
  return digits.slice(0, -18) + (fraction ? `.${fraction}` : "");
}

function useWallet(view: PageProps["view"]) {
  const [result, setResult] = useState<{ wallet: LocalWallet | undefined; revision: number; profile: string }>();
  const [revision, setRevision] = useState(0);
  const nextRead = useRef(0);
  const { generation, profile } = view.connection.state === "online" ? view.connection.status : {};
  const read = view.bridge?.localWallet;
  useEffect(() => {
    if (!read || !generation || !profile) {
      setResult(undefined);
      return;
    }
    let closed = false;
    const update = async () => {
      // Respect the main process read limit on manual and post-payment refresh.
      nextRead.current = performance.now() + 1600;
      const wallet = await read().catch(() => undefined);
      if (closed) return;
      setResult({ wallet, profile, revision });
      timer = setTimeout(update, 5000);
    };
    let timer = setTimeout(update, Math.max(0, nextRead.current - performance.now()));
    return () => { closed = true; clearTimeout(timer); };
  }, [generation, profile, read, revision]);
  const wallet = generation && result?.profile === profile && result?.wallet?.generation === generation ? result.wallet : undefined;
  return { wallet, refreshing: result?.revision !== revision, refresh: () => setRevision((n) => n + 1) };
}

const right = { display: "block", textAlign: "right" } as const;

function Purse({ colour, label, amount = unknown }: { colour: string; label: string; amount?: string }) {
  return (
    <div>
      <b>{amount}</b>
      <span className="key" style={{ "--c": colour, fontSize: 13 } as CSSProperties}>{label}</span>
    </div>
  );
}

function AddMoney({ close, check, start }: {
  close: () => void;
  check?: ReturnType<typeof useOwnerAction> | undefined;
  start?: ReturnType<typeof ownerNodeStart>;
}) {
  const address = check?.report?.address;
  return (
    <Sheet label="Add money" title="Add money" close={close}
      text="Only disposable test BUNKER on local chain 31337 is supported."
      actions={<><Btn label="Done" onClick={close} />
        {start ? <StartDaemon start={start} /> : address ? <CopyBtn text={address} label="Copy address" />
          : check ? <OwnerButton decision={check} kind="go">Show test address</OwnerButton>
          : <Btn label="Copy address" icon="copy" kind="go" soon />}</>}>
      {check ? <Warn>Test tokens have no value. Never send real funds to this account.</Warn>
        : <NotYet>There’s no wallet yet, so there’s no address and nothing here is live. Don’t send anything.</NotYet>}
      {start ? <p>Start the local daemon before checking your test address.</p>
        : <code className="public-pin">{address ?? "No address yet"}</code>}
      {check && <OwnerStatus decision={check} success="Test address confirmed. Balance unknown." />}
    </Sheet>
  );
}

function Quick({ go, view }: Pick<PageProps, "go" | "view">) {
  const call = view.bridge?.privateAction;
  const start = ownerNodeStart(view);
  const check = useOwnerAction(call, { action: "wallet-address" });
  const address = check.report?.address;
  return (
    <Screen id="quick" full>
      <div className="first recovery">
        <div className="first-cols">
          <div>
            <h1>Your built-in wallet.<br />Local tests only.</h1>
            <p className="lead">{start ? "Start the local daemon to check your wallet or make a recovery kit."
              : "Use a disposable vault to check its public wallet address."}</p>
            {!call && <NotYet>The built-in wallet needs the installed signer. There’s no address to send to.</NotYet>}
            <ul className="done roomy">
              <li><Ic name="coins" /><span><b>Test BUNKER</b> on local chain 31337. These tokens have no value.</span><span /></li>
              <li><Ic name="shield-check" /><span><b>One recovery kit</b> brings back your owner key and built-in wallet.</span><span /></li>
            </ul>
            <Warn>Never send real funds to a test address. Live Base payments are disabled.</Warn>
            <div className="row" style={{ marginTop: 26 }}>
              {start ? <StartDaemon start={start} />
                : call && !address && <OwnerButton kind="go big" decision={check}><Ic name="wallet" />Show test address</OwnerButton>}
              <Btn label="Make a recovery kit" icon="shield-check" kind={!call || address ? "go big" : "big"} disabled={check.pending} onClick={() => go("kit")} />
              <Btn label="Open wallet" icon="link-2" kind="big" disabled={check.pending} onClick={() => go("wallet")} />
            </div>
          </div>
          <div className="plate">
            <h2>Built-in test address</h2>
            <code className="public-pin">{address ?? "No address yet"}</code>
            {address && <CopyBtn text={address} label="Copy address" />}
            <OwnerStatus decision={check} success="Address confirmed by the signer." />
            <div style={{ marginTop: 18 }}><Btn label="Look around first" disabled={check.pending} onClick={() => go("home")} /></div>
          </div>
        </div>
      </div>
      <div className="window-drag" />
    </Screen>
  );
}

export function WalletPage(props: PageProps) {
  if (props.screen === "quick") return <Quick key={props.view.connection.state} go={props.go} view={props.view} />;
  return <WalletRead {...props} />;
}

function WalletRead({ screen, go, view }: PageProps) {
  const data = useWallet(view);
  const key = view.connection.state === "online" ? `${view.connection.status.profile}/${view.connection.status.generation}` : "";
  return <WalletSnapshot key={key} screen={screen} go={go} {...data} purchase={view.bridge?.localPurchase}
    kitPurchase={view.bridge?.localKitPurchase} privateAction={view.bridge?.privateAction} start={ownerNodeStart(view)} />;
}

function heldAmount(order: LocalOrder) {
  return BigInt(order.deposited) - BigInt(order.spent);
}

export function WalletSnapshot({ screen, go, wallet, purchase, kitPurchase, privateAction, start, refresh, refreshing = false }: Pick<PageProps, "go" | "screen"> & {
  wallet: LocalWallet | undefined;
  purchase?: LocalPurchase | undefined;
  kitPurchase?: LocalPurchase | undefined;
  privateAction?: PrivateCall | undefined;
  start?: ReturnType<typeof ownerNodeStart>;
  refresh?: () => void;
  refreshing?: boolean;
}) {
  const close = useCallback(() => go("wallet"), [go]);
  const [selection, select] = useState<"deploy" | LocalOrder>();
  const dismiss = useCallback(() => select(undefined), []);
  const check = useOwnerAction(privateAction, { action: "wallet-address" });
  const address = check.report?.address;
  const samePayer = !!address && address.toLowerCase() === wallet?.payer;
  const [signer, setSigner] = useState<"Built-in wallet" | "Browser wallet">("Browser wallet");
  const kit = signer === "Built-in wallet";
  const sign = kit ? (samePayer ? kitPurchase : undefined) : purchase;
  const enabled = !!wallet?.sponsor && !!sign && !!refresh;
  const { pending, submit, status } = usePurchase(sign, refresh, kit);
  const busy = (!!wallet && refreshing) || !!pending || check.pending;
  const available = wallet ? bunkerAmount(wallet.balance) : unknown;
  const held = (wallet?.orders ?? []).filter(r => r.state !== "refunded");
  const reserved = held.reduce((total, r) => total + heldAmount(r), 0n);
  const selected = selection && selection !== "deploy" ? held.find(r =>
    r.name === selection.name && r.state === selection.state && r.hours === selection.hours) : undefined;
  const manage = enabled && wallet.paired;
  useEffect(() => {
    if (selection && (!manage || (selection !== "deploy" && !selected))) dismiss();
  }, [selection, manage, selected, dismiss]);
  const local = wallet ? `Local test BUNKER · ${wallet.payer}` : "";
  return (
    <Screen id={screen}>
      <Head title={<span className="big"><span aria-hidden="true">{available}</span><span className="unseen">{wallet ? `${available} test BUNKER` : "Wallet, balance not known"}</span></span>}
        text={local || (start ? "Start the local daemon to check your built-in wallet."
          : privateAction ? "No connected test payer. Check the address in your vault." : "No wallet yet. No BUNKER and no address on Base.")}
        actions={enabled ? <PurchaseActions kit={kit} paired={wallet.paired} busy={busy} refreshing={refreshing} deploy={() => select("deploy")}
          refresh={refresh} submit={submit} /> :
          privateAction ? <>
            {!wallet && <Btn label="Add money" icon="arrow-down-left" disabled={busy} onClick={() => go("receive")} />}
            <Btn label="Make a recovery kit" icon="shield-check" disabled={busy} onClick={() => go("kit")} />
          </> :
            <><Btn label="Add money" icon="arrow-down-left" soon={!!wallet} onClick={() => go("receive")} /><Btn label="Send" icon="arrow-up-right" soon /></>}>
        {wallet?.sponsor && <p>
          <St kind={wallet.paired ? "live" : "off"} label={wallet.paired ? "Paired" : "Disconnected"} />
          {" · Gas sponsor "}<code style={{ overflowWrap: "anywhere" }}>{wallet.sponsor}</code>
        </p>}
      </Head>
      <div className="body" style={{ paddingTop: 0 }}>
        <div style={{ marginTop: 22 }}>
          {wallet || privateAction ? <Warn>Local test chain only. Chain ID 31337. These tokens have no value. Never send real funds to this account.</Warn>
            : !pending && <NotYet>The wallet isn’t switched on yet. There’s no balance, address or payment, and nothing on this screen is live.</NotYet>}
          {privateAction && screen !== "receive" && <div className="wallet-inspect">
            <div className="row">
              {start ? <StartDaemon start={start} /> : <OwnerButton decision={check} disabled={busy || !!selection || kit}>
                <Ic name="wallet" />{address ? "Check another vault" : "Check built-in wallet"}
              </OwnerButton>}
              {address && <>
                <code className="public-pin">{address}</code>
                <CopyBtn text={address} label="Copy address" />
              </>}
            </div>
            <OwnerStatus decision={check} mismatch={wallet && !samePayer ? "This vault belongs to a different payer." : undefined}
              success={wallet ? "This address matches the test payer." : "Address confirmed. To pay, open a sponsored local test profile with this address as its payer."} />
            {kitPurchase && purchase && ((wallet?.sponsor && samePayer) || kit) &&
              <Seg label="Payment signer" options={["Browser wallet", "Built-in wallet"]} value={signer}
                set={busy || selection ? undefined : setSigner} />}
          </div>}
          {status && <div role="status" className="wallet-status">{status}</div>}
        </div>
        <div className="split-bar" aria-hidden="true"><i style={{ "--c": "var(--quiet)", flex: 1 } as CSSProperties} /></div>
        <div className="purse">
          <Purse colour="var(--ink)" label="Available" amount={available} />
          <Purse colour="var(--move)" label="Staked" />
          <Purse colour="var(--edge)" label="Reserved for your agents" amount={wallet ? bunkerAmount(String(reserved)) : unknown} />
        </div>
        <div className="half" style={{ marginTop: 44 }}>
          <section>
            <h2 style={{ marginBottom: 6 }}>Activity</h2>
            <Table head={[wallet ? "Agent" : "When", "What", <span key="amount" style={right}>BUNKER</span>]} rows={(wallet?.orders ?? []).filter(r => r.state !== "missing").flatMap(r => [
              [r.name, "Deposited", bunkerAmount(r.deposited)],
              ...(r.spent !== "0" ? [[r.name, "Spent", bunkerAmount(r.spent)]] : []),
              ...(r.refunded !== "0" ? [[r.name, "Refunded", bunkerAmount(r.refunded)]] : []),
            ])} empty="Nothing yet" />
          </section>
          <section>
            <h2 style={{ marginBottom: 6 }}>Reserved runtime</h2>
            <Table head={["Agent", wallet ? "Term" : "Ends", <span key="amount" style={right}>In escrow</span>,
              ...(manage ? [<span key="manage" className="unseen">Actions</span>] : [])]} rows={held.map(r => [
              r.name, r.state === "missing" ? "Draft" : `${r.hours} h`, bunkerAmount(String(heldAmount(r))),
              ...(manage ? [<Btn key="manage" id={`wallet-manage-${r.name}`} label={r.state === "active" ? "Manage" : "Resume"}
                title={`Manage runtime for ${r.name}`} disabled={busy} onClick={() => select(r)} />] : []),
            ])} empty="None yet" />
            <p className="soft" style={{ marginTop: 12, maxWidth: "42ch" }}>
              Hosts are paid as they keep your agents alive. Whatever they don’t earn comes back to you.
            </p>
          </section>
        </div>
      </div>
      {!wallet && screen === "receive" && <AddMoney close={close} start={start} check={privateAction ? check : undefined} />}
      {manage && !busy && (selection === "deploy" || selected) &&
        <PurchaseSheet kit={kit} order={selected} held={selected ? bunkerAmount(String(heldAmount(selected))) : "0"}
          close={dismiss} submit={submit} />}
    </Screen>
  );
}
