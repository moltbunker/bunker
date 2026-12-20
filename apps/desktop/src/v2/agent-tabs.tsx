import { type ReactNode, useCallback, useEffect, useRef } from "react";
import { clock } from "../agent-history";
import type { DesktopBridge } from "../bridge";
import type { WasmFleet } from "../wasm-bridge";
import { AgentTalk } from "./agent-talk";
import { Btn, CopyBtn, Done, Ic, Line, NotYet, Seg, Sheet, St, Table, Toggle, Warn, soonTitle, unknown } from "./kit";
import { SecretsPanel, StoragePanel } from "./private-storage";
import type { ScreenId } from "./view";

// The tabs of one agent's page and the sheets that open over them. The page
// header, the lifelines and the tab bar belong to the caller.

export const agentTabs = [
  ["agent", "Clones"], ["talk", "Talk"], ["web", "Web address"], ["storage", "Storage"], ["connect", "Connections"],
  ["versions", "Versions"], ["snapshots", "Snapshots"], ["inbox", "Inbox"], ["rights", "Permissions"],
] as const satisfies readonly (readonly [ScreenId, string])[];

const sheetOver = {
  extend: "agent", name: "web", unlock: "storage", models: "connect", secret: "connect", helper: "rights",
} as const satisfies Partial<Record<ScreenId, ScreenId>>;

export function tabOf(screen: ScreenId): ScreenId {
  if (screen in sheetOver) return sheetOver[screen as keyof typeof sheetOver];
  return agentTabs.some(([id]) => id === screen) ? screen : "agent";
}

// The words for an agent's state, for the agents list and every tab.
export const stateWords: Record<WasmFleet["state"], string> = {
  prepared: "Not signed",
  stopped: "Resting",
  starting: "Starting",
  ready: "Ready to go live",
  serving: "Alive",
  degraded: "Recovering",
  expired: "Ended",
};

function day(at: number, now: number) {
  const date = new Date(at * 1000);
  const sameYear = date.getFullYear() === new Date(now).getFullYear();
  return date.toLocaleDateString([], { day: "numeric", month: "short", ...(sameYear ? {} : { year: "numeric" }) });
}

function signed(at: number, now: number) {
  const today = new Date(at * 1000).toDateString() === new Date(now).toDateString();
  return today ? `Today ${clock(at)}` : day(at, now);
}

type Nav = { go: (screen: ScreenId) => void };

function Body({ note, children }: { note?: string; children: ReactNode }) {
  return (
    <div className="body" style={{ paddingTop: 20 }}>
      {note && <div style={{ marginBottom: 18 }}><NotYet>{note}</NotYet></div>}
      {children}
    </div>
  );
}

// A meter of something nothing measures yet. It stays empty.
function Used({ label, text }: { label: string; text: string }) {
  return (
    <div className="cap use">
      <b>{label}</b>
      <div className="meter" role="img" aria-label={`${label}: ${text}`} />
      <span className="soft">{text}</span>
    </div>
  );
}

function Talk({ name }: { name: string }) {
  return (
    <Body note="Talking to an agent from this window isn’t switched on yet. Nothing here is live.">
      <div className="talk">
        <p className="soft">Nothing said yet.</p>
        <div className="row" style={{ maxWidth: 560 }}>
          <label className="grow">
            <input className="input" placeholder={`Say something to ${name}`} aria-label="Message" disabled title={soonTitle} />
          </label>
          <Btn label="Send" icon="play" soon />
        </div>
      </div>
    </Body>
  );
}

function Web({ go, local, fleet }: Nav & { local?: ReactNode; fleet?: WasmFleet }) {
  const url = fleet?.siteUrl;
  return (
    <Body {...(!url && { note: "Web addresses are available for website packages. This agent has no assigned web address." })}>
      <div className="cols">
        <section>
          {url ? (
            <Line title="Website address" text="Assigning a name does not publish this website.">
              <St kind="wait" label="Access not checked" />
            </Line>
          ) : <Toggle title="Open on the web" text="Anyone with the address can visit." on={false} soon />}
          {local}
          <h2 style={{ margin: "18px 0 2px" }}>Its names</h2>
          {url ? (
            <Line title={<code className="public-pin" id="site-address">{url}</code>} text="The name stays the same when clones move.">
              <span id="site-copy"><CopyBtn text={url} label="Copy address" /></span>
            </Line>
          ) : <p className="soft" style={{ padding: "10px 0" }}>None yet.</p>}
          <div style={{ marginTop: 8 }}><Btn label="Choose a name" icon="plus" onClick={() => go("name")} /></div>
        </section>
        <aside>
          <h2>Included this month</h2>
          <Used label="Traffic" text="Not measured" />
          <Used label="Processor" text="Not measured" />
          <p className="soft" style={{ marginTop: 8 }}>Past the limit it slows down and we tell you. No surprise bills.</p>
        </aside>
      </div>
    </Body>
  );
}

function Storage({ go }: Nav) {
  return (
    <Body note="Agents can’t save data yet. Nothing on this tab is live.">
      <div className="cols">
        <section>
          <div className="between">
            <p><b style={{ fontWeight: 600 }}>Nothing</b> <span className="soft">is stored yet</span></p>
            <span className="row"><Btn label="Download everything" icon="download" soon /></span>
          </div>
          <div className="meter" role="img" aria-label="Nothing is stored yet" style={{ margin: "10px 0 18px" }} />
          <Table head={["Name", "Size", "Who can read it", "Saved"]} rows={[]} empty="Nothing stored yet." />
        </section>
        <aside>
          <section className="sec">
            <h2>Who holds the key</h2>
            <p className="soft">Only your devices. We can’t read it, and neither can the nodes that keep it.</p>
            <div style={{ marginTop: 12 }}><Btn label="Let the agent open it" icon="key-round" onClick={() => go("unlock")} /></div>
          </section>
          <section className="sec">
            <h2>When its time runs out</h2>
            <p className="soft">Everything is kept for 30 more days, then deleted. Extend in that time and it comes back.</p>
          </section>
        </aside>
      </div>
    </Body>
  );
}

function Connect({ go, secrets }: Nav & { secrets?: ReactNode }) {
  return (
    <Body note={secrets ? "AI models and outside sites aren’t switched on yet." :
      "AI models, secrets and outside sites aren’t switched on yet. Nothing on this tab is live."}>
      <div className="half">
        <section>
          <div className="between"><h2>AI models</h2><Btn label="Change" icon="sliders-horizontal" onClick={() => go("models")} /></div>
          <Used label="Today" text="Nothing spent" />
          <Line title="Models from" text="Not chosen" />
          <Line title="It can use" text="None" />
        </section>
        <section>
          {secrets ?? <>
            <div className="between"><h2>Secrets</h2><Btn label="Add a secret" icon="plus" onClick={() => go("secret")} /></div>
            <p className="soft" style={{ padding: "10px 0" }}>None yet.</p>
          </>}
          <h2 style={{ marginTop: 22 }}>Sites it can reach</h2>
          <p className="soft" style={{ padding: "10px 0" }}>None yet.</p>
        </section>
      </div>
    </Body>
  );
}

// What a fresh list says about the one version that exists. A list that is
// no longer fresh only says what was last seen.
function VersionState({ fleet, fresh, now }: { fleet: WasmFleet; fresh: boolean; now: number }) {
  const word = stateWords[fleet.state];
  if (!fresh) return <St kind="off" label={`Last seen ${word.toLowerCase()}`} />;
  if (now >= fleet.expires * 1000) return <St kind="off" label={stateWords.expired} />;
  switch (fleet.state) {
    case "serving": return <St kind="live" label={word} />;
    case "degraded": return <St kind="stop" label={word} />;
    case "ready": return <St kind="move" label={word} />;
    case "starting": return <St kind="wait" label={word} />;
    default: return <St kind="off" label={word} />;
  }
}

function Versions({ fleet, fresh }: { fleet: WasmFleet; fresh: boolean }) {
  const now = Date.now();
  return (
    <Body>
      <Table head={["Version", "Signed", "What changed", "State", ""]} empty="No version yet."
        rows={[[<b key="version">1</b>, signed(fleet.created, now), unknown, <VersionState key="state" fleet={fleet} fresh={fresh} now={now} />, ""]]} />
    </Body>
  );
}

function Snapshots() {
  return (
    <Body note="Snapshots aren’t switched on yet. Nothing on this tab is live.">
      <div className="between" style={{ marginBottom: 14 }}>
        <p className="soft">Sealed copies of its memory. Only your key opens them.</p>
        <Btn label="Take snapshot" icon="camera" soon />
      </div>
      <Table head={["Taken", "Why", "Size", "Kept on", ""]} rows={[]} empty="No snapshots yet." />
    </Body>
  );
}

function Inbox() {
  return (
    <Body note="The inbox isn’t switched on yet. Nothing on this tab is live.">
      <p className="soft" style={{ marginBottom: 14 }}>Sealed messages for you. They wait on other nodes while this Mac sleeps.</p>
      <Table head={["Message", "Arrived", "State", ""]} rows={[]} empty="No messages yet." />
    </Body>
  );
}

// Both lists say only what an agent does today: it answers on its routes,
// and a new version needs the owner's signature.
function Rights({ fleet, go }: Nav & { fleet: WasmFleet }) {
  const routes = `Answer on its ${fleet.routes.length === 1 ? "route" : "routes"}: ${fleet.routes.join(", ")}`;
  return (
    <Body>
      <div className="thirds">
        <section>
          <h2>Can do alone</h2>
          <div style={{ marginTop: 6 }}><Done icon="check" items={[routes]} /></div>
        </section>
        <section>
          <h2>Has to ask you</h2>
          <div style={{ marginTop: 6 }}><Done icon="pen-line" items={["Release a new version"]} /></div>
        </section>
        <section>
          <h2>Who else can update it</h2>
          <p className="soft" style={{ padding: "10px 0" }}>Nobody yet.</p>
          <div style={{ marginTop: 6 }}><Btn label="Let someone update it" icon="users" onClick={() => go("helper")} /></div>
        </section>
      </div>
    </Body>
  );
}

type SheetProps = { fleet: WasmFleet; close: () => void };

function Extend({ fleet, close }: SheetProps) {
  const now = Date.now();
  const ended = now >= fleet.expires * 1000;
  return (
    <Sheet label="Extend runtime" title={`Give ${fleet.name} more time`} text="Same version, same three clones." close={close}
      actions={<><Btn label="Cancel" onClick={close} /><Btn label="Sign and extend" icon="key-round" kind="go" soon /></>}>
      <NotYet>Extending runtime isn’t switched on yet. Nothing here is live, and nothing is charged.</NotYet>
      <div style={{ marginTop: 16 }}><Seg label="More time" options={["24 hours", "7 days", "30 days"]} value={undefined} soon /></div>
      <div style={{ margin: "20px 0" }}>
        <div className="pays"><span>{ended ? "Ended" : "Lives until"}</span><span>{`${day(fleet.expires, now)}, ${clock(fleet.expires)}`}</span></div>
        <div className="pays sum"><span>Cost</span><span>{unknown}</span></div>
      </div>
      <Toggle title="Extend by itself" text="Adds 30 days before time runs out" on={false} soon />
      <Line title="Never more than" text="A month, when it extends by itself">
        <Seg label="Never more than" options={["$3", "$5", "$10"]} value={undefined} soon />
      </Line>
    </Sheet>
  );
}

function Name({ fleet, close }: SheetProps) {
  return (
    <Sheet wide label="Choose a name" title="Choose a name" text={`It points to ${fleet.name}. The free name keeps working too.`} close={close}
      actions={<><Btn label="Cancel" onClick={close} /><Btn label="Sign and buy" icon="key-round" kind="go" soon /></>}>
      <NotYet>Names aren’t sold yet. Nothing here is live, and nothing is charged.</NotYet>
      <label className="row suffix" style={{ marginTop: 16 }}>
        <input className="input" maxLength={40} autoComplete="off" spellCheck={false} aria-label="Name" disabled title={soonTitle} />
        <span className="soft">.moltbunker.dev</span>
      </label>
      <div className="between" style={{ minHeight: 52, marginTop: 14 }}>
        <St kind="wait" label="Not checked" />
        <span><b className="big" style={{ fontSize: 30, lineHeight: "38px" }}>{unknown}</b><span className="unit">a year</span></span>
      </div>
      <p className="soft" style={{ marginTop: 8 }}>
        Shorter names cost more: five letters $10, four $50, three $100. It belongs to your key, so your recovery kit brings it back.
      </p>
    </Sheet>
  );
}

function Unlock({ fleet, close }: SheetProps) {
  return (
    <Sheet wide label="Let the agent open its data" title={`Let ${fleet.name} open its own data?`}
      text="It can read and save private data while your devices are off." close={close}
      actions={<><Btn label="Keep it sealed" onClick={close} /><Btn label="Sign and allow" icon="key-round" kind="go" soon /></>}>
      <NotYet>Agents have no stored data yet, so there is no key to hand over. Nothing here is live.</NotYet>
      <Warn>The people running its node could see this data while the agent uses it.</Warn>
      <div style={{ marginTop: 16 }}>
        <Done icon="check" items={[
          "Only on MoltBunker’s trusted nodes", "Only this agent’s data", "You can take the key back, but not what was already read",
        ]} />
      </div>
    </Sheet>
  );
}

function Models({ fleet, close }: SheetProps) {
  return (
    <Sheet wide label="AI models" title={`AI models for ${fleet.name}`} text="It stops asking when it reaches the daily limit." close={close}
      actions={<><Btn label="Cancel" onClick={close} /><Btn label="Sign and save" icon="key-round" kind="go" soon /></>}>
      <NotYet>AI models aren’t switched on yet. Nothing here is live, and nothing is spent.</NotYet>
      <div className="opt slim" style={{ marginTop: 8 }}>
        <b>Spend up to</b>
        <div>
          <Seg label="Spend up to" options={["$1", "$2", "$5", "$10"]} value={undefined} soon />
          <p className="soft">A day. The model cost is paid in USDC.</p>
        </div>
      </div>
      <div className="opt slim">
        <b>Models from</b>
        <div>
          <Seg label="Models from" options={["Our gateway", "My own key"]} value={undefined} soon />
          <p className="soft">Our gateway works while this Mac sleeps, with no key to look after. Your own key stays on this Mac, so it works only while this Mac is on.</p>
        </div>
      </div>
      <p className="note" style={{ marginTop: 8 }}>
        <Ic name="eye" />
        <span>We don’t store questions or answers. Our gateway and most model companies can still read them on the way through.</span>
      </p>
    </Sheet>
  );
}

function Secret({ fleet, close }: SheetProps) {
  return (
    <Sheet wide label="Add a secret" title="Add a secret" text={`Such as a key for a service ${fleet.name} uses.`} close={close}
      actions={<><Btn label="Cancel" onClick={close} /><Btn label="Sign and add" icon="key-round" kind="go" soon /></>}>
      <NotYet>Secrets aren’t switched on yet. Nothing here is live, and nothing is kept.</NotYet>
      <label className="field" style={{ marginTop: 16 }}><span>Name</span><input className="input" disabled title={soonTitle} /></label>
      <label className="field" style={{ marginTop: 14 }}>
        <span>Secret</span><input className="input" type="password" autoComplete="off" disabled title={soonTitle} />
      </label>
      <div style={{ marginTop: 18 }}>
        <Seg label="Where it is kept" options={["This Mac only", "Trusted nodes too"]} value={undefined} soon />
      </div>
      <p className="soft" style={{ marginTop: 10 }}>On this Mac only, the agent can use it only while this Mac is on.</p>
      <Warn>We run the trusted nodes, so we could read a secret kept there. Use a key you can cancel.</Warn>
    </Sheet>
  );
}

function Helper({ fleet, close }: SheetProps) {
  return (
    <Sheet wide label="Let someone update it" title={`Let someone update ${fleet.name}`} text="A person or a coding agent. They never get your key."
      close={close} actions={<><Btn label="Cancel" onClick={close} /><Btn label="Sign and allow" icon="key-round" kind="go" soon /></>}>
      <NotYet>Letting someone else update an agent isn’t switched on yet. Nothing here is live.</NotYet>
      <label className="field" style={{ marginTop: 16 }}>
        <span>Their code</span><input className="input code" autoComplete="off" spellCheck={false} disabled title={soonTitle} />
      </label>
      <p className="small soft" style={{ marginTop: 5 }}>They see it in MoltBunker under Settings.</p>
      <div className="opt slim" style={{ marginTop: 8 }}>
        <b>Until</b>
        <div><Seg label="Until" options={["7 days", "30 days", "90 days"]} value={undefined} soon /></div>
      </div>
      <div className="half" style={{ gap: 24, marginTop: 6 }}>
        <section><h2>They can</h2><Done icon="check" items={["Update this agent"]} /></section>
        <section><h2>They can’t</h2><Done icon="x" items={["Spend BUNKER", "Read private data", "Reach other agents", "Let others in"]} /></section>
      </div>
      <p className="soft" style={{ marginTop: 12 }}>You can end it at any time. An update that’s already live stays until you go back a version.</p>
    </Sheet>
  );
}

function TabBody({ tab, go, fleet, fresh, clones }: {
  tab: ScreenId; go: (screen: ScreenId) => void; fleet: WasmFleet; fresh: boolean; clones: ReactNode;
}) {
  switch (tab) {
    case "talk": return <Talk name={fleet.name} />;
    case "web": return <Web go={go} />;
    case "storage": return <Storage go={go} />;
    case "connect": return <Connect go={go} />;
    case "versions": return <Versions fleet={fleet} fresh={fresh} />;
    case "snapshots": return <Snapshots />;
    case "inbox": return <Inbox />;
    case "rights": return <Rights fleet={fleet} go={go} />;
    // Without clones to draw, the caller draws the Clones tab itself.
    default: return clones ? <Body>{clones}</Body> : null;
  }
}

function TabSheet({ screen, ...props }: SheetProps & { screen: ScreenId }) {
  switch (screen) {
    case "extend": return <Extend {...props} />;
    case "name": return <Name {...props} />;
    case "unlock": return <Unlock {...props} />;
    case "models": return <Models {...props} />;
    case "secret": return <Secret {...props} />;
    case "helper": return <Helper {...props} />;
    default: return null;
  }
}

export function AgentTab({ screen, go, fleet, fresh, clones, privateAction, askAgent, openSite, busy }: {
  screen: ScreenId; go: (screen: ScreenId) => void; fleet: WasmFleet; fresh: boolean; clones: ReactNode;
  privateAction?: DesktopBridge["privateAction"] | undefined;
  askAgent?: DesktopBridge["askAgent"];
  openSite?: (() => void) | undefined;
  busy?: boolean;
}) {
  const tab = tabOf(screen);
  // The caller may hand over a new `go` each time the agent list refreshes.
  // An open sheet must not take that for a new way to close: it would grab
  // the keyboard focus again on every refresh.
  const latest = useRef(go);
  useEffect(() => { latest.current = go; });
  const close = useCallback(() => latest.current(tab), [tab]);
  if ((openSite || fleet.siteUrl) && tab === "web") {
    const ready = fresh && fleet.active && fleet.running && (fleet.state === "serving" || fleet.state === "degraded") &&
      fleet.slots.some(s => s.state === "serving");
    return <>
      <Web go={go} fleet={fleet} local={
        <div className="row" style={{ marginBlock: 10, flexWrap: "wrap" }}>
          {openSite && <button type="button" className="btn" id="site-serve" data-bunker-setup="site-serve"
            data-bunker-agent={fleet.agent} data-bunker-release={fleet.release}
            disabled={busy || !ready} onClick={openSite}><Ic name="globe" />Open it on this Mac</button>}
          {!ready && <span className="soft">Needs a live clone.</span>}
        </div>
      } />
      <TabSheet screen={screen} fleet={fleet} close={close} />
    </>;
  }
  if (askAgent && tab === "talk") {
    return <Body><AgentTalk key={`${fleet.agent}/${fleet.release}`} ask={askAgent} fleet={fleet} fresh={fresh} /></Body>;
  }
  if (privateAction && tab === "storage") {
    return (
      <Body>
        <StoragePanel fleet={fleet} fresh={fresh} privateAction={privateAction}
          sheet={screen === "unlock" ? "allow" : undefined} open={() => go("unlock")} close={close} />
      </Body>
    );
  }
  if (privateAction && tab === "connect") {
    return (
      <>
        <Connect go={go} secrets={<SecretsPanel fleet={fleet} fresh={fresh} privateAction={privateAction}
          sheet={screen === "secret" ? "secret-set" : undefined} open={() => go("secret")} close={close} />} />
        {screen === "models" && <Models fleet={fleet} close={close} />}
      </>
    );
  }
  return (
    <>
      <TabBody tab={tab} go={go} fleet={fleet} fresh={fresh} clones={clones} />
      <TabSheet screen={screen} fleet={fleet} close={close} />
    </>
  );
}
