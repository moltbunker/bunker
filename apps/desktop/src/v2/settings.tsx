import { type ReactNode, useCallback, useState } from "react";
import type { Daemon } from "../home";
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
function StartDaemon({ start }: { start: () => Promise<boolean> }) {
  const [asked, setAsked] = useState(false);
  return (
    <button type="button" className="btn go" data-bunker-node="start" disabled={asked}
      onClick={() => { setAsked(true); void start().finally(() => setAsked(false)); }}>
      <Ic name="power" />Start daemon
    </button>
  );
}

export function DaemonLine({ view }: { view: View }) {
  const { daemon, bridge, connection } = view;
  const [title, text] = daemonWords[daemon];
  if (daemon !== "off") {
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
  return (
    <Screen id={sheet ? "webhook" : "settings"}>
      <Head title="Settings" text="Your keys, your Mac, your rules." />
      <div className="body">
        <NotYet>
          Start at login, stopping the daemon from here, update checks, alerts and browser pairing aren’t switched on yet. Nothing on this page turns them on.
        </NotYet>
        <div className="half" style={{ marginTop: 24 }}>
          <div>
            <section className="sec"><h2>Daemon</h2>
              <Toggle title="Start at login" text="Your agents come back when your Mac does" on={false} soon />
              <DaemonLine view={view} />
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
              <Line title="Recovery kit" text={<>Made and checked in a terminal with <code>bunker kit make</code></>}>
                <Btn label="Make a new one" icon="shield-check" onClick={() => go("kit")} />
              </Line>
              <Line title="Wallet" text="No wallet yet"><Btn label="Open" icon="wallet" onClick={() => go("wallet")} /></Line>
            </section>
            <section className="sec"><h2>Browsers that can look in</h2>
              <p className="soft">None yet</p>
              <div style={{ marginTop: 6 }}><Btn label="Pair a browser" icon="link-2" soon /></div>
            </section>
          </div>
        </div>
        {/* The pages the app had before these screens. The drawing has no
            place for them, so they sit under it. */}
        {more && <section className="sec" style={{ marginTop: 28 }}><h2>More</h2>{more}</section>}
      </div>
      {sheet && <WebhookSheet close={close} />}
    </Screen>
  );
}
