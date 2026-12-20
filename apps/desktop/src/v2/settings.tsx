import { type ReactNode, useCallback, useState } from "react";
import type { Daemon } from "../home";
import { allowAction } from "../lifecycle";
import { StoredAgents } from "./stored-agents";
import { Btn, Head, Ic, Line, NotYet, Screen, Sheet, soonTitle, Toggle, Warn } from "./kit";
import type { PageProps, View } from "./view";

// What the daemon line reads for each state. Only a daemon that answered
// reads as live.
const daemonWords: Record<Daemon, readonly [string, string]> = {
  live: ["Daemon is live", "Keeps running after you close the app"],
  starting: ["Daemon is starting", "Nothing is confirmed yet. This takes a few seconds"],
  paused: ["Daemon is paused", "This Mac is locked. Bunker checks on your agents again when you’re back"],
  off: ["Daemon is off", "This Mac hosts nothing right now"],
  silent: ["Daemon isn’t answering", "This window can’t confirm anything right now"],
};

// The Mac shows its own question before the node starts, and it only takes
// the request after a real click on a button that carries this mark. The
// kit button has no place for the mark, so this one is drawn by hand.
export function StartDaemon({ start }: { start: () => Promise<boolean> }) {
  const [asked, setAsked] = useState(false);
  return (
    <button type="button" className="btn go" data-bunker-node="start" disabled={asked}
      onClick={() => { setAsked(true); void start().finally(() => setAsked(false)); }}>
      <Ic name="power" />Start daemon
    </button>
  );
}

function NodeButton({ view, action, label }: { view: View; action: "storage" | "drain" | "stop"; label: string }) {
  const [pending, setPending] = useState(false);
  const { bridge, connection } = view;
  const allowed = action === "storage" ? connection.state === "local-offline" || connection.state === "local-failed"
    : connection.state === "online" && allowAction(connection.status, action);
  return <button type="button" className="btn" data-bunker-node={action} disabled={pending || !allowed}
    onClick={async () => {
      if (!bridge?.nodeAction || pending || !allowed) return;
      setPending(true);
      try { await bridge.nodeAction(action); } finally { setPending(false); }
    }}>{label}</button>;
}

export function DaemonLine({ view }: { view: View }) {
  const { daemon, bridge, connection } = view;
  const [title, text] = daemonWords[daemon];
  if (daemon !== "off") {
    if (bridge?.nodeAction && connection.state === "online") {
      const draining = connection.status.state === "draining";
      return <Line title={draining ? "Finishing work" : title}
        text={draining ? "Stop the daemon once its jobs and reserved slots are clear." : text}>
        <NodeButton view={view} action={draining ? "stop" : "drain"} label={draining ? "Stop daemon" : "Stop taking work"} />
      </Line>;
    }
    return <Line title={title} text={text}><span className="row"><Btn label="Finish work and stop" icon="power" soon /></span></Line>;
  }
  // As on Home: a start is offered only while the local node is offline or failed to start.
  const startNode = connection.state === "local-offline" || connection.state === "local-failed" ? bridge?.startNode : undefined;
  if (!bridge || !startNode) {
    return <Line title={title} text={<>{text}. Start it from a terminal with <code>bunker daemon start</code></>} />;
  }
  return <Line title={title} text={text}><span className="row"><StartDaemon start={() => startNode.call(bridge)} /></span></Line>;
}

const alerts = ["A clone is lost or replaced", "Time is running out", "An update is ready or live", "A limit is reached"] as const;

function WebhookSheet({ close }: { close: () => void }) {
  return (
    <Sheet wide label="Send alerts to a web address" title="Send alerts to a web address"
      text="For Slack, Discord or your own server. Every message is signed." close={close}
      actions={<><Btn label="Cancel" onClick={close} /><Btn label="Send a test" icon="bell" soon /><Btn label="Turn on" kind="go" soon /></>}>
      <NotYet>Alerts to a web address aren’t switched on yet. Nothing here is saved or sent.</NotYet>
      <label className="field" style={{ marginTop: 16 }}>
        <span>Web address</span>
        <input className="input code" type="password" autoComplete="off" disabled title={soonTitle} />
      </label>
      <div style={{ marginTop: 14 }}>
        {alerts.map((alert) => (
          <label className="row" style={{ padding: "5px 0" }} key={alert}>
            <input type="checkbox" className="check" disabled title={soonTitle} /><span>{alert}</span>
          </label>
        ))}
      </div>
      <Warn>Alerts go out while this Mac sleeps, so our trusted nodes keep this address and could read it.</Warn>
    </Sheet>
  );
}

export function SettingsPage({ screen, go, view, version, more }: PageProps & { version: string; more?: ReactNode }) {
  const close = useCallback(() => go("settings"), [go]);
  const sheet = screen === "webhook";
  const call = view.bridge?.privateAction;
  const node = view.connection.state === "online" ? view.connection.status : undefined;
  return (
    <Screen id={sheet ? "webhook" : "settings"}>
      <Head title="Settings" text="Your keys, your Mac, your rules." />
      <div className="body">
        <NotYet>
          Start at login, update checks, web alerts and browser access to this Mac aren’t switched on yet.
        </NotYet>
        <div className="half" style={{ marginTop: 24 }}>
          <div>
            <section className="sec"><h2>Daemon</h2>
              <Toggle title="Start at login" text="Your agents come back when your Mac does" on={false} soon />
              <DaemonLine view={view} />
              {view.bridge?.nodeAction && view.daemon === "off" && <Line title="Private storage"
                text="Choose your trusted configuration for this start only.">
                <NodeButton view={view} action="storage" label="Start with storage" />
              </Line>}
            </section>
            <section className="sec"><h2>Version</h2>
              <Line title={`MoltBunker ${version}`.trim()} text="Installed on this Mac">
                <Btn label="Check for updates" icon="refresh-cw" soon />
              </Line>
            </section>
            <section className="sec"><h2>Alerts</h2>
              <Toggle title="On this Mac" text="When a clone is lost or time is running out" on={false} soon />
              <Line title="To a web address" text="Off. Works while this Mac sleeps">
                <Btn label="Set up" icon="bell" onClick={() => go("webhook")} />
              </Line>
            </section>
          </div>
          <div>
            <section className="sec"><h2>Keys</h2>
              <Line title="Owner key" text="Signs your agents. Never leaves this Mac" />
              <Line title="Recovery kit" text={call ? "Back up your keys in the signer’s terminal." : <>Made and checked in a terminal with <code>bunker kit make</code></>}>
                <Btn label="Make a new one" icon="shield-check" onClick={() => go("kit")} />
              </Line>
              {call && <div className="row">
                <Btn label="Check kit" onClick={() => go("kitcheck")} />
                <Btn label="Restore keys" onClick={() => go("restore")} />
              </div>}
              <Line title="Wallet" text={call ? "Recovery wallet and browser payments" : "No wallet yet"}><Btn label="Open" icon="wallet" onClick={() => go("wallet")} /></Line>
            </section>
            <section className="sec"><h2>Browsers that can look in</h2>
              <p className="soft">None yet</p>
              <div style={{ marginTop: 6 }}><Btn label="Pair a browser" icon="link-2" soon /></div>
            </section>
          </div>
        </div>
        {call && <StoredAgents key={node ? `${node.profile}/${node.generation}` : "offline"} call={call} ready={node?.state === "ready"} />}
        {/* The pages the app had before these screens. The drawing has no
            place for them, so they sit under it. */}
        {more && <section className="sec" style={{ marginTop: 16 }}><h2>More</h2>{more}</section>}
      </div>
      {sheet && <WebhookSheet close={close} />}
    </Screen>
  );
}
