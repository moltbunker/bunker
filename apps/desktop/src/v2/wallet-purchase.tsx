import { useEffect, useRef, useState } from "react";
import type { LocalPurchase, PurchaseArgs, PurchaseError, PurchaseResult } from "../purchase-bridge";
import type { LocalOrder } from "../wallet-bridge";
import { Btn, Ic, Sheet, St } from "./kit";

type Action = Exclude<PurchaseArgs[0], "cancel">;
type Outcome = { action: Action; result: PurchaseResult; kit: boolean };

// Each real click authorizes exactly one signer channel.
function mark(action: PurchaseArgs[0], kit: boolean) {
  return kit ? { "data-bunker-kit-purchase": action } : { "data-bunker-purchase": action };
}

const pendingText: Record<Action, string> = {
  pair: "Review the pairing request in your browser wallet.",
  disconnect: "Disconnecting your wallet…",
  deploy: "Choose your build and review the payment and release.",
  resume: "Review the remaining steps for this release.",
  extend: "Review the extra runtime in your browser wallet.",
  refund: "Review the stop and refund request.",
};

const confirmed: Record<Action, string> = {
  pair: "Wallet paired.",
  disconnect: "Wallet disconnected.",
  deploy: "Deployment confirmed.",
  resume: "Deployment confirmed.",
  extend: "Runtime extended.",
  refund: "Refund confirmed.",
};

const failures: Record<PurchaseError, string> = {
  cancelled: "Review cancelled. Check activity before trying again.",
  busy: "Finish the open request first.",
  unavailable: "The node didn’t answer. Check activity before trying again.",
  denied: "The request was refused. Check the node’s desktop permissions.",
  stale: "The wallet or release changed. Refresh and review it again.",
  wallet: "Check the account and local chain in your browser wallet, then pair again.",
  build: "Check the agent name, build folder and public probe input.",
  owner: "Check the owner vault for this release.",
  payment: "Payment unconfirmed. Check your balance and reserved runtime before trying again.",
  proof: "The clones couldn’t prove readiness. Check reserved runtime to resume or get a refund.",
};

export function usePurchase(purchase: LocalPurchase | undefined, refresh: (() => void) | undefined, kit = false) {
  // Keep the original signer reachable for cancellation if the balance
  // briefly disappears during a refresh.
  const active = useRef<LocalPurchase | undefined>(undefined);
  const cancelling = useRef(false);
  const [pending, setPending] = useState<Action>();
  const [outcome, setOutcome] = useState<Outcome>();
  const [stopping, setStopping] = useState(false);
  useEffect(() => {
    if (!outcome?.result.ok) return;
    const timer = setTimeout(() => setOutcome(undefined), 8000);
    return () => clearTimeout(timer);
  }, [outcome]);

  async function submit(...args: PurchaseArgs) {
    if (!purchase || active.current || args[0] === "cancel") return;
    active.current = purchase;
    const action = args[0];
    setPending(action);
    setOutcome(undefined);
    try {
      setOutcome({ action, kit, result: await purchase(...args) });
    } catch {
      setOutcome({ action, kit, result: { ok: false, error: "unavailable" } });
    } finally {
      setPending(undefined);
      active.current = undefined;
      // An interrupted review can have a confirmed deposit. Always reread.
      refresh?.();
    }
  }

  async function cancel() {
    if (!active.current || cancelling.current) return;
    cancelling.current = true;
    setStopping(true);
    try {
      await active.current("cancel");
    } catch {
      // Only the original request can tell us the outcome.
    } finally {
      setStopping(false);
      cancelling.current = false;
    }
  }

  const status = pending
    ? <div className="between">
        <St kind="wait" label={kit && (pending === "pair" || pending === "extend")
          ? "Review the built-in test wallet request in the signer’s terminal." : pendingText[pending]} />
        <button type="button" className="btn" id="wallet-cancel" {...mark("cancel", kit)}
          disabled={stopping} onClick={cancel}>{stopping ? "Cancelling…" : "Cancel"}</button>
      </div>
    : outcome && (outcome.result.ok
      ? <St kind="live" label={confirmed[outcome.action]} />
      : <St kind={outcome.result.error === "cancelled" ? "off" : "stop"}
          label={outcome.kit && outcome.result.error === "wallet" ? "Check that the chosen vault matches the test payer, then pair again." : failures[outcome.result.error]} />);

  return { submit, pending, status };
}

export function PurchaseSheet({ order, held, close, submit, kit = false }: {
  kit?: boolean;
  order: LocalOrder | undefined;
  held: string;
  close: () => void;
  submit: (...args: PurchaseArgs) => void;
}) {
  const [name, setName] = useState("");
  const [input, setInput] = useState("");
  const [hours, setHours] = useState(String((order?.hours ?? 0) + 1));
  const active = order?.state === "active";
  const funded = order?.state === "funded";
  const refund = active || funded;
  const min = active ? order.hours + 1 : 1;
  const max = 8783;
  const amount = funded ? order.hours : Number(hours);
  const nameOK = /^[a-z][a-z0-9-]{0,47}$/.test(name);
  const inputOK = !/[\0\p{Cs}]/u.test(input) && new TextEncoder().encode(input).length <= 1024;
  const hoursOK = funded || (/^[1-9][0-9]{0,3}$/.test(hours) && amount >= min && amount <= max);
  const ready = hoursOK && (!!order || (nameOK && inputOK));
  const action = active ? "extend" : order ? "resume" : "deploy";
  const title = active ? "Manage runtime" : order ? "Resume deployment" : "Deploy an agent";
  const send = (...args: PurchaseArgs) => {
    close();
    submit(...args);
  };
  const review = () => {
    if (!ready) return;
    if (!order) send("deploy", { name, input, hours: amount });
    else if (active) send("extend", order.name, amount);
    else send("resume", order.name, amount);
  };
  return (
    <Sheet label={title} title={title} close={close} wide
      text={`${kit ? "Built-in test wallet" : "Browser wallet"} · Local test chain 31337. The sponsor pays gas. Review the exact BUNKER amount before signing.`}
      actions={<>
        <Btn label="Cancel" onClick={close} />
        {refund && <button type="button" id="wallet-refund" className="btn"
          {...mark("refund", kit)} data-bunker-agent={order.name} onClick={() => send("refund", order.name)}>
          Stop and refund
        </button>}
        {(funded || min <= max) && <button type="button" className="btn go" id="wallet-submit" disabled={!ready}
          {...mark(action, kit)} data-bunker-agent={order?.name} onClick={review}>
          {active ? "Review extension" : order ? "Review deployment" : "Choose build"}
        </button>}
      </>}>
      <div className="stack wallet-fields">
        {order ? <>
          <h3>{order.name}</h3>
          {refund ? <p>{order.hours} h reserved. {held} test BUNKER in escrow. Stopping closes this order and returns the unspent balance.</p>
            : <p>This draft hasn’t been funded yet.</p>}
        </> : <>
          <label className="field">
            <span>Agent name</span>
            <input id="wallet-name" className="input" value={name} onChange={(e) => setName(e.target.value)}
              autoComplete="off" spellCheck={false} maxLength={48} aria-invalid={!!name && !nameOK} />
            <small className="soft">Start with a lowercase letter. Use lowercase letters, digits and hyphens.</small>
          </label>
          <label className="field">
            <span>Public probe input</span>
            <textarea id="wallet-input" className="input" rows={2} value={input} onChange={(e) => setInput(e.target.value)}
              autoComplete="off" spellCheck={false} maxLength={1024} aria-invalid={!inputOK} />
            <small className="soft">{inputOK ? "Match the test input for this build. All three hosts can read it." : "Use up to 1,024 bytes of plain text."}</small>
          </label>
        </>}
        {!funded && min <= max && <label className="field">
          <span>{active ? "New total runtime in hours" : "Runtime in hours"}</span>
          <input id="wallet-hours" className="input" inputMode="numeric" maxLength={4} value={hours}
            onChange={(e) => setHours(e.target.value)} aria-invalid={!hoursOK} />
          <small className="soft">Choose {min} to {max} whole hours.{active && " You pay only for the extra hours."}</small>
        </label>}
        {!order && <p className="soft">Choose the folder with agent.wasm and receipt.json to run three clones on invited nodes.</p>}
      </div>
    </Sheet>
  );
}

export function PurchaseActions({ paired, busy, refreshing, deploy, refresh, submit, kit = false }: {
  kit?: boolean;
  paired: boolean;
  busy: boolean;
  refreshing: boolean;
  deploy: () => void;
  refresh: () => void;
  submit: (...args: PurchaseArgs) => void;
}) {
  return <>
    <Btn label={refreshing ? "Refreshing…" : "Refresh"} id="wallet-refresh" disabled={busy} onClick={refresh} />
    {paired ? <>
      <button type="button" id="wallet-disconnect" className="btn" {...mark("disconnect", kit)}
        disabled={busy} onClick={() => submit("disconnect")}>Disconnect</button>
      <Btn label="Deploy agent" id="wallet-deploy" kind="go" disabled={busy} onClick={deploy} />
    </> : <button type="button" id="wallet-pair" className="btn go" {...mark("pair", kit)}
      disabled={busy} onClick={() => submit("pair")}><Ic name="link-2" />{kit ? "Pair built-in wallet" : "Pair browser wallet"}</button>}
  </>;
}
