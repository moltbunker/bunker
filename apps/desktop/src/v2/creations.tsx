import { useEffect, useRef, useState } from "react";
import {
  type AccountAction, categories, type CreationCall, type CreationData, type CreationRequest, type CreationResult,
  creationIntent, type Market, publicAccount, type TokenDetails, type TokenDraft, validCreationRequest,
} from "../creations-bridge";
import { Btn, CopyBtn, Head, Ic, Kv, Screen, St } from "./kit";
import type { PageProps } from "./view";
import "./creations.css";

const sections = [
  ["launch", "Launch token"], ["list", "My tokens"], ["earnings", "Earnings"], ["drafts", "Drafts"], ["activity", "Activity"],
] as const;
type Section = typeof sections[number][0];
type DraftFields = TokenDetails & { agent: string };
const empty: DraftFields = { agent: "", name: "", symbol: "", category: "Other", description: "" };
const when = (seconds: number) => new Date(seconds * 1000).toLocaleString();
const bytes = (text: string) => new TextEncoder().encode(text).length;
const prompt = {
  list: "View tokens created by a public wallet on the local test chain.",
  earnings: "Check creator fees in test BUNKER. Only the creator wallet can approve a claim.",
  activity: "View the latest local transactions for a public wallet.",
};
type Controls = { busy: boolean; send: (q: CreationRequest) => void };

function explain(q: CreationRequest, error: Extract<CreationResult, { ok: false }>["error"]) {
  switch (error) {
    case "unconfigured": return "Set the trusted Base Sepolia Launcher and deployment with bunker creations launcher, then try again.";
    case "offline": return "Launcher is offline. Start the local test service before reviewing.";
    case "busy": return "Another request is still in progress. Try again after it finishes.";
    case "invalid": return "This Mac couldn’t verify the response. Update the app and the local test service together.";
    case "denied": return "Action cancelled. Return to this window to try again.";
    case "unavailable": return "The local tools aren’t responding. Open the installed Mac app and try again.";
    default:
      if (q.action === "launch" || q.action === "launch_status")
        return "Couldn’t verify this V3 launch. Check the deployment, issuer, name and symbol before trying again.";
      if (q.action === "prepare") return "Draft not saved. Check for a reserved name or symbol and the 100-draft limit.";
      if (q.action === "drafts" || q.action === "discard" || q.action === "resume")
        return "Couldn’t open the local draft. Refresh Drafts in the installed Mac app.";
      if (q.action === "claim") return "No claim opened. Refresh earnings and check the creator address and local service.";
      return "Couldn’t read this wallet. Check that the local Launcher is running and up to date.";
  }
}

function requestFor(section: Section, account: string): CreationRequest | undefined {
  if (section === "drafts") return { version: 1, action: "drafts" };
  if (section !== "launch" && publicAccount(account)) return { version: 1, action: section, account };
}

function Action({ q, label, id, busy, send, primary = false }: Controls & {
  q: CreationRequest; label: string; id?: string; primary?: boolean;
}) {
  const valid = validCreationRequest(q);
  const review = q.action === "resume" || q.action === "claim" || q.action === "launch";
  return (
    <button type="button" className={primary ? "btn go" : "btn"} id={id} disabled={busy || !valid}
      data-bunker-creation={valid ? creationIntent(q) : undefined} onClick={() => send(q)}>
      {review && <Ic name="arrow-up-right" />}{label}
    </button>
  );
}

type Issuer = { account: string; edit: (account: string) => void; result: CreationData | undefined };

export function DirectLaunch({ draft, issuer, ...controls }: Controls & { draft: TokenDraft; issuer: Issuer }) {
  const { account, edit, result } = issuer;
  const q = { version: 1, action: "launch", id: draft.id, account } as const;
  const checked = result?.action === "launch_status" && result.account === account.toLowerCase() &&
    result.drafts?.[0]?.id === draft.id ? result : undefined;
  const listed = checked?.status === "recent" || checked?.status === "finalized";
  return (
    <section className="creation-direct stack">
      <h2>Base Sepolia · V3</h2>
      <p className="soft">Direct launch uses the name, symbol and public issuer address. Your wallet approves issuance on chain 84532.</p>
      <label className="field">
        <span>Issuer wallet</span>
        <input id="creation-issuer" className="input" value={account} onChange={e => edit(e.target.value.trim())}
          autoComplete="off" spellCheck={false} disabled={controls.busy} placeholder="Public address · 0x…" />
      </label>
      {account && !publicAccount(account) && <p role="alert">Use a public address with 42 characters. Never enter a private key.</p>}
      <div className="row">
        {!listed && <Action label="Review V3 launch" id="creation-launch" q={q} primary {...controls} />}
        <Action label="Check status" id="creation-status" q={{ ...q, action: "launch_status" }} {...controls} />
      </div>
      {checked && <>
        <St kind={checked.status === "finalized" ? "live" : "wait"}
          label={checked.status === "finalized" ? "Finalized" : checked.status === "recent" ? "Recent · awaiting finality" : "No listing found"} />
        {checked.status !== "finalized" && <p className="soft">Check your wallet receipt before retrying. Recent listings can change.</p>}
        <div className="creation-evidence">
          {listed && <><p>Token</p><code>{checked.token}</code><p>Pool ID</p><code>{checked.poolId}</code></>}
          <p>Market agent ID</p><code>{checked.agentId}</code>
          <p>Deployment</p><code>{checked.deployment}</code>
        </div>
      </>}
    </section>
  );
}

function Launch({ value, change, names, saved, issuer, ...controls }: Controls & {
  value: DraftFields; change: (fields: DraftFields) => void; names: string[]; saved: TokenDraft | undefined;
  issuer: Issuer;
}) {
  const { agent, name, symbol, category, description } = value;
  const q = { version: 1, action: "prepare", name: name.trim(), symbol, category, description, ...(agent && { agent }) } as const;
  const confirmed = saved && validCreationRequest(q);
  return (
    <div className="creation-editor">
      <div className="stack">
        <label className="field">
          <span>Agent on this Mac · optional</span>
          <select id="creation-agent" value={agent} disabled={controls.busy} className="input"
            onChange={e => change({ ...value, agent: e.target.value })}>
            <option value="">No agent selected</option>
            {agent && !names.includes(agent) && <option value={agent}>{agent} · last seen</option>}
            {names.map(n => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>
        <p className="soft">The label stays on this Mac. Selecting an agent grants no ownership or signing rights.</p>
        <div className="creation-pair">
          <label className="field">
            <span>Token name · {bytes(q.name)}/48 bytes</span>
            <input id="creation-name" value={name} disabled={controls.busy} maxLength={48} autoComplete="off"
              className="input" onChange={e => change({ ...value, name: e.target.value })} />
          </label>
          <label className="field">
            <span>Symbol</span>
            <input id="creation-symbol" value={symbol} disabled={controls.busy} maxLength={10} autoComplete="off"
              className="input" spellCheck={false} onChange={e => change({ ...value, symbol: e.target.value.toUpperCase() })} />
          </label>
        </div>
        <label className="field">
          <span>Category</span>
          <select id="creation-category" className="input" value={category} disabled={controls.busy} onChange={e => {
            const next = categories.find(c => c === e.target.value);
            if (next) change({ ...value, category: next });
          }}>{categories.map(c => <option key={c}>{c}</option>)}</select>
        </label>
        <label className="field">
          <span>Public description · {bytes(description)}/1,000 bytes</span>
          <textarea id="creation-description" className="input" value={description} rows={4} maxLength={1000}
            placeholder="Optional. Keep passwords, private keys and other secrets out."
            disabled={controls.busy} onChange={e => change({ ...value, description: e.target.value })} />
        </label>
        <p className="soft">Use 2–10 letters or digits for the symbol, starting with a letter. Keep each field on one line and leave out angle brackets.</p>
        <div className="row">
          {confirmed ? <Action id="creation-review" label="Review local launch" {...controls}
            q={{ version: 1, action: "resume", id: saved.id }} /> :
            <Action id="creation-save" primary label="Save draft" {...controls} q={q} />}
          {confirmed && <Btn label="New draft" disabled={controls.busy} onClick={() => change(empty)} />}
        </div>
      </div>
      <aside className="sheet stack">
        <St kind={confirmed ? "live" : "move"} label={confirmed ? "Saved on this Mac" : "Unsigned draft"} />
        <h2>{q.name || "New token"}</h2>
        <Kv rows={[["Market", `${symbol || "—"} / BUNKER`], ["Local chain", "31337"]]} />
        <p className="soft">{confirmed ? "Local review includes the category and description. Browser history can retain review links." :
          "Save a draft to review it locally or launch on Base Sepolia V3. Your wallet approves each launch."}</p>
        {confirmed && <DirectLaunch draft={saved} issuer={issuer} {...controls} />}
      </aside>
    </div>
  );
}

function DraftRow({ draft, open, ...controls }: Controls & { draft: TokenDraft; open: () => void }) {
  return (
    <li className="creation-row stack">
      <div className="between">
        <div><h2>{draft.name} · {draft.symbol}</h2><p className="soft">{draft.category} · {when(draft.createdAt)}</p></div>
        <div className="row">
          <Action label="Discard…" q={{ version: 1, action: "discard", id: draft.id }} {...controls} />
          <Action label="Review local launch" q={{ version: 1, action: "resume", id: draft.id }} {...controls} />
          <Btn label="Base Sepolia" disabled={controls.busy} onClick={open} />
        </div>
      </div>
      {draft.agent && <p>Local agent · <code>{draft.agent}</code></p>}
      {draft.description && <p>{draft.description}</p>}
    </li>
  );
}

export function MarketRow({ market, earnings, ...controls }: Controls & { market: Market; earnings: boolean }) {
  const available = /[1-9]/.test(market.claimable);
  return (
    <li className="creation-row stack" data-pool={market.poolId}>
      <div className="between">
        <div><h2>{market.name} · {market.symbol}</h2><code>{market.token}</code></div>
        {earnings && available ? <Action label="Review claim" {...controls}
          q={{ version: 1, action: "claim", account: market.creator, poolId: market.poolId }} /> :
          <CopyBtn text={market.token} label="Copy token address" />}
      </div>
      {earnings && <dl className="creation-amounts">
        <div><dt>Earned</dt><dd>{market.earned}</dd></div>
        <div><dt>Claimed</dt><dd>{market.claimed}</dd></div>
        <div><dt>Claimable</dt><dd>{market.claimable}</dd></div>
      </dl>}
      <details>
        <summary>Market details</summary>
        <Kv rows={[["Creator", market.creator], ["Pool ID", market.poolId], ["Market agent ID", market.agentId]]} />
      </details>
    </li>
  );
}

export function AccountResults({ section, data, ...controls }: Controls & { section: AccountAction; data: CreationData }) {
  const [limit, setLimit] = useState(20);
  if (section === "activity") {
    const events = data.events ?? [];
    return events.length ? <ul>
      {events.map(e => <li className="creation-row" key={e.kind + e.hash}>
        <div className="between"><b>{e.kind} · Block {e.block}</b><span className="soft">{when(e.time)}</span></div>
        <code>{e.hash}</code>
      </li>)}
    </ul> : <p>No recent activity for this address.</p>;
  }
  const markets = data.markets ?? [];
  if (!markets.length) return <p>No tokens found for this creator address.</p>;
  return (
    <>
      {section === "earnings" && <p className="soft">All amounts in test BUNKER. Refresh after a claim to see the latest totals.</p>}
      <ul>{markets.slice(0, limit).map(m => <MarketRow key={m.poolId} market={m} earnings={section === "earnings"} {...controls} />)}</ul>
      {limit < markets.length && <Btn label="Show more" onClick={() => setLimit(limit + 20)} />}
    </>
  );
}

export function ManualFields({ fields }: { fields: TokenDetails }) {
  const rows = [["Name", fields.name], ["Symbol", fields.symbol], ["Category", fields.category], ["Description", fields.description]] as const;
  return (
    <div className="creation-manual">
      {rows.map(([key, text]) => text && <div className="between" key={key}>
        <div><b>{key}</b><p>{text}</p></div>
        <div><CopyBtn text={text} label={`Copy ${key.toLowerCase()}`} /></div>
      </div>)}
    </div>
  );
}

export function Creations({ view, go, sourceAgent, call }: Pick<PageProps, "go" | "view"> & {
  sourceAgent?: string | undefined; call: CreationCall;
}) {
  const [section, setSection] = useState<Section>("launch");
  const [draft, setDraft] = useState<DraftFields>({ ...empty, agent: sourceAgent ?? "" });
  const [saved, setSaved] = useState<TokenDraft>();
  const [account, setAccount] = useState("");
  const [issuer, setIssuer] = useState("");
  const [data, setData] = useState<CreationData>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ error: boolean; text: string; manual?: TokenDetails }>();
  const message = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (notice) message.current?.scrollIntoView({ block: "nearest" });
  }, [notice]);
  const names = view.fresh ? [...new Set(view.fleets.map(f => f.name))].sort() : [];
  async function send(q: CreationRequest) {
    if (busy || !validCreationRequest(q)) return;
    setBusy(true);
    setNotice(undefined);
    // A previous listing is no longer evidence once a refresh starts.
    if (q.action === "launch_status") setData(undefined);
    try {
      const result = await call(q);
      if (!result.ok) {
        setNotice({ error: true, text: explain(q, result.error) });
        return;
      }
      switch (q.action) {
        case "prepare":
          setSaved(result.data.drafts?.[0]);
          break;
        case "resume":
        case "launch":
        case "claim":
          if (result.manual && result.data.drafts?.[0]) {
            setNotice({ error: false, manual: result.data.drafts[0],
              text: "Launcher opened a blank form. This version needs manual entry. Copy the saved fields below into your browser. The link contains no draft data." });
            break;
          }
          setNotice({ error: false, text: q.action === "launch" ?
            "V3 review opened in your browser. Check the issuer and launch terms. After wallet approval, choose Check status." :
            "Review opened in your browser. Check the creator account and terms there. No transaction was sent by this app." });
          break;
        case "discard":
          setData(old => old && { ...old, drafts: (old.drafts ?? []).filter(d => d.id !== q.id) });
          if (saved?.id === q.id) { setSaved(undefined); setDraft(empty); }
          setNotice({ error: false, text: "Local draft discarded." });
          break;
        default: setData(result.data);
      }
    } catch {
      setNotice({ error: true, text: explain(q, "unavailable") });
    } finally { setBusy(false); }
  }
  function visit(next: Section) {
    setSection(next);
    setNotice(undefined);
    setData(undefined);
    const q = requestFor(next, account);
    if (q) void send(q);
  }
  const controls = { busy, send };
  const lookup = requestFor(section, account);
  return (
    <Screen id="creations">
      <Head title="Creations" text={view.bridge?.creationsLab ?
        "Isolated test market · 127.0.0.1:14310 · Use disposable wallets only." :
        "Build on this Mac, test locally or launch a token on Base Sepolia."}
        actions={<>
          <Btn id="creation-new-agent" icon="bot" label="New agent" disabled={busy || !view.bridge?.wasmSetup} onClick={() => go("deploy")} />
          <Btn id="creation-website" icon="globe" label="Website" disabled={busy || !view.bridge?.wasmSetup} onClick={() => go("site")} />
        </>} />
      <nav className="tabs" aria-label="Creations">
        {sections.map(([key, label]) => {
          const q = requestFor(key, account);
          return <button key={key} type="button" data-tab={key} aria-current={section === key ? "page" : undefined}
            data-bunker-creation={q && creationIntent(q)} onClick={() => visit(key)} disabled={busy}>{label}</button>;
        })}
      </nav>
      <div className="body stack">
        {notice && <p ref={message} className={notice.error ? "note stop" : "note"} role={notice.error ? "alert" : "status"}>{notice.text}</p>}
        {notice?.manual && <ManualFields fields={notice.manual} />}
        {busy && <p className="soft" role="status">Checking on this Mac…</p>}
        {section === "launch" ? <Launch value={draft} change={fields => {
          setNotice(undefined); setDraft(fields); setSaved(undefined); setData(undefined);
        }} saved={saved} names={names} issuer={{ account: issuer, result: data, edit: account => {
          setIssuer(account); setNotice(undefined); setData(undefined);
        } }} {...controls} /> : section === "drafts" ? (
          <>
            <div className="between">
              <p className="soft">Unsigned drafts saved on this Mac. Review opens public fields in your browser.</p>
              <Action label="Refresh" q={{ version: 1, action: "drafts" }} {...controls} />
            </div>
            {data && (data.drafts?.length ? <ul>{data.drafts.map(d => <DraftRow key={d.id} draft={d} open={() => {
              const { name, symbol, category, description, agent } = d;
              setDraft({ name, symbol, category, description, agent: agent ?? "" });
              setSaved(d); visit("launch");
            }} {...controls} />)}</ul> :
              <p>No token drafts saved yet.</p>)}
          </>
        ) : (
          <>
            <p>{prompt[section]}</p>
            <div className="row">
              <input aria-label="Public wallet address" className="input grow" id="creation-account" placeholder="Public test address · 0x…"
                disabled={busy} value={account} spellCheck={false} autoComplete="off" onChange={e => {
                  setAccount(e.target.value.trim()); setData(undefined); setNotice(undefined);
                }} />
              <button type="button" className="btn go" id="creation-load" disabled={!lookup || busy}
                data-bunker-creation={lookup && creationIntent(lookup)} onClick={() => visit(section)}>
                {data ? "Refresh" : "Load"}
              </button>
            </div>
            {account && !lookup && <p role="alert">Use the 42-character public address, starting with 0x. Never enter a key.</p>}
            {data && <AccountResults section={section} data={data} {...controls} />}
          </>
        )}
      </div>
    </Screen>
  );
}
