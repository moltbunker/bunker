import type { ScreenIcon } from "@bunker/ui/screen-icons";
import { useEffect, useState } from "react";
import { clock } from "../agent-history";
import { Btn, Head, Ic, Line, NotYet, Screen, Seg, Sheet, St, soonTitle, Table, Tabs, Toggle, unknown } from "./kit";
import type { PageProps, ScreenId, View } from "./view";

const NET: readonly (readonly [ScreenId, string])[] = [["network", "Nodes"], ["share", "Shared from this Mac"], ["tor", "Tor"]];
type Go = PageProps["go"];

// The daemon's own count of its connections to other nodes, with the time it
// was read. The main process allows few of these reads a minute, so the
// count is read when the tab opens and always shown with its time.
export type Counted = { count: number; at: number };

function useConnections(view: View, wanted: boolean) {
  const [counted, setCounted] = useState<Counted>();
  const bridge = view.bridge;
  const ask = wanted && view.daemon === "live" && view.fresh;
  useEffect(() => {
    if (!ask || !bridge) return;
    let open = true;
    bridge.getNodeReview().then((review) => {
      if (open && review.ok && review.networkEnabled) setCounted({ count: review.connections, at: Math.floor(Date.now() / 1000) });
    }, () => {});
    return () => { open = false; };
  }, [ask, bridge]);
  return counted;
}

export function NetworkPage({ screen, go, view }: PageProps) {
  const [dark, setDark] = useState(false);
  const counted = useConnections(view, screen === "network");
  if (screen === "tor") return <Tor go={go} view={view} />;
  if (screen === "share" || screen === "port") return <Share go={go} port={screen === "port"} />;
  return <Nodes go={go} view={view} dark={dark} press={() => setDark((was) => !was)} counted={counted} />;
}

function NetTabs({ on, go }: { on: ScreenId; go: Go }) {
  return <Tabs items={NET} on={on} go={(id) => { const tab = NET.find(([to]) => to === id); if (tab) go(tab[0]); }} />;
}

const many = (count: number, one: string) => `${count} ${count === 1 ? one : `${one}s`}`;
const listed = (names: readonly string[]) =>
  names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;

// What is known about this Mac as a node. Only a fresh answer from a live
// daemon reads as now. Everything else says what was last heard.
function macState({ daemon, fresh, checked }: View) {
  if (daemon === "live" && fresh) return <St kind="live" label="You" />;
  if (daemon === "live") return <St kind="wait" label={checked ? `Checked ${clock(checked)}` : "Checking…"} />;
  if (daemon === "starting") return <St kind="wait" label="Daemon starting" />;
  if (daemon === "paused") return <St kind="off" label="Paused" />;
  if (daemon === "silent") return <St kind="stop" label="Daemon silent" />;
  return <St kind="off" label="Daemon off" />;
}

export function Nodes({ go, view, dark, press, counted }: {
  go: Go; view: View; dark: boolean; press: () => void; counted?: Counted | undefined;
}) {
  // Every clone this app deploys runs on this Mac, so each agent with
  // clones holds them here.
  const here = view.fleets.filter((fleet) => fleet.slots.length > 0);
  const names = here.map((fleet) => fleet.name);
  const clones = here.reduce((sum, fleet) => sum + fleet.slots.length, 0);
  const now = view.daemon === "live" && view.fresh;
  const links = counted ? ` At ${clock(counted.at)} this Mac had ${many(counted.count, "connection")} to other nodes.` : "";
  const when = view.checked ? `At ${clock(view.checked)}` : "When last heard";

  let title: string, text: string;
  if (dark && clones) {
    title = `This Mac goes dark. ${names.length === 1 ? `${names[0]} goes` : `All ${names.length} agents go`} dark with it.`;
    text = `${listed(names)} ${names.length === 1 ? "loses" : "lose"} every clone, because no other node holds one. ${names.length === 1 ? "It stays" : "They stay"} dark until this Mac is back.`;
  } else if (dark) {
    title = "This Mac goes dark. No agent goes with it.";
    text = "No clone is on this Mac, so there is nothing to lose.";
  } else if (clones) {
    title = "A single point of failure";
    text = `${now ? `Your ${many(clones, "clone")} ${clones === 1 ? "is" : "are all"}` : `${when} your ${many(clones, "clone")} ${clones === 1 ? "was" : "were all"}`} on this Mac. Hosting on other nodes comes next. Pick a node to see what happens if it goes dark.${links}`;
  } else if (now) {
    title = "No clones yet";
    text = `Deploy an agent and its clones start on this Mac. Hosting on other nodes comes next.${links}`;
  } else {
    title = "No clones known";
    text = view.checked ? `Your daemon last answered at ${clock(view.checked)} and listed no clones.` : "Your daemon hasn’t answered yet.";
  }

  return (
    <Screen id="network">
      <Head title={title} text={text} actions={<Btn label="Invite a node" icon="plus" soon />} />
      <NetTabs on="network" go={go} />
      <div className="body">
        <div style={{ marginBottom: 28 }}>
          <NotYet>Hosting on other nodes isn’t switched on yet, so there is nobody to invite and no node ready to take over. What you see for this Mac is what your daemon reported.</NotYet>
        </div>
        <div className="regions">
          <section>
            <h2>This Mac</h2>
            <button type="button" className="node" aria-pressed={dark} onClick={press}>
              <span className="between"><b>This Mac</b>{dark ? <St kind="stop" label="Dark" icon="wifi-off" /> : macState(view)}</span>
              <span className="holds">{names.length ? names.join(", ") : "No agents"}</span>
            </button>
          </section>
        </div>
        <section style={{ marginTop: 44 }}>
          <h2 style={{ marginBottom: 8 }}>Ready to take over</h2>
          <Table head={["Node", "Region", "Tier", "Reputation", "Free power"]} rows={[]} empty="No other node yet." />
        </section>
      </div>
    </Screen>
  );
}

// The switch a tab carries in its heading. Neither feature is built, so it
// reads off and can't be turned.
function HeadSwitch({ label, name }: { label: string; name: string }) {
  return (
    <label className="row">
      <b style={{ fontWeight: 600 }}>{label}</b>
      <input type="checkbox" className="switch" checked={false} readOnly disabled title={soonTitle} aria-label={name} />
    </label>
  );
}

type Hop = readonly [icon: ScreenIcon, name: string, text: string, dark?: boolean];

function Circuit({ hops, three }: { hops: readonly Hop[]; three?: boolean }) {
  return (
    <ol className={three ? "circuit three" : "circuit"}>
      {hops.map(([icon, name, text, dark]) => (
        <li key={name} className={dark ? "dark" : undefined}>
          <div className="ball"><Ic name={icon} /></div><b>{name}</b><span className="soft">{text}</span>
        </li>
      ))}
    </ol>
  );
}

const sharePath: readonly Hop[] = [
  ["laptop", "One port on this Mac", "Only this port can be reached"],
  ["shield-check", "MoltBunker gateway", "Blocks attacks, so it can read the traffic"],
  ["globe", "Anyone with the address", "Nobody, nothing is shared"],
];

export function Share({ go, port }: { go: Go; port: boolean }) {
  const back = () => go("share");
  return (
    <Screen id={port ? "port" : "share"}>
      <Head title="Share a website from this Mac" text="Put something you’re working on online. No port opens on your router."
        actions={<HeadSwitch label="Sharing is off" name="Sharing" />} />
      <NetTabs on="share" go={go} />
      <div className="body" style={{ paddingTop: 40 }}>
        <div style={{ marginBottom: 28 }}>
          <NotYet>Sharing a website from this Mac isn’t switched on yet. Nothing is shared, and no address or visitor here is real until it is.</NotYet>
        </div>
        <Circuit three hops={sharePath} />
        <div className="cols" style={{ marginTop: 40 }}>
          <section>
            <h2>Its address</h2>
            <Line title="No address yet" text="Nothing is shared from this Mac"><Btn label="Copy" icon="copy" soon /></Line>
            <Toggle title="Ask visitors for a password" text="Only people you give it to get in" on={false} soon />
            <Line title="Stop sharing" text="It also goes dark when this Mac sleeps">
              <Seg label="Stop sharing" options={["In 1 hour", "Tonight", "When I say"]} value={undefined} soon />
            </Line>
            <div style={{ marginTop: 10 }}><Btn label="Share something else" icon="plus" onClick={() => go("port")} /></div>
          </section>
          <aside>
            <section className="sec">
              <h2>Want it to stay up?</h2>
              <p className="soft" style={{ marginBottom: 14 }}>Deploy it as three clones. Today they run on this Mac too.</p>
              <Btn label="Deploy it" icon="rocket" onClick={() => go("site")} />
            </section>
            <section className="sec"><h2>{unknown} a month</h2><p className="soft">No price is set and nothing is paid.</p></section>
          </aside>
        </div>
      </div>
      {port && (
        <Sheet wide label="Share something else" title="What do you want to share?"
          text="Websites running on this Mac will be listed here. Nothing else on your Mac or home network can be reached."
          close={back}
          actions={<><Btn label="Cancel" onClick={back} /><Btn label="Share it" icon="globe" kind="go" soon /></>}>
          <NotYet>Sharing isn’t switched on yet. This Mac isn’t searched for running websites, so there is nothing to pick.</NotYet>
          <p className="soft" style={{ marginTop: 14 }}>None listed.</p>
        </Sheet>
      )}
    </Screen>
  );
}

// How Tor works. It says nothing about this Mac.
const torPath: readonly Hop[] = [
  ["laptop", "This Mac", "You"],
  ["eye-off", "First relay", "Sees you, not where you’re going", true],
  ["eye-off", "Middle relay", "Sees neither", true],
  ["eye-off", "Last relay", "Sees the destination, not you", true],
  ["globe", "The network", "Sees only Tor"],
];

export function Tor({ go, view }: { go: Go; view: View }) {
  return (
    <Screen id="tor">
      <Head title="Go dark" text="Send your traffic through Tor. No relay knows both who you are and what you’re reaching."
        actions={<HeadSwitch label="Tor is off" name="Tor" />} />
      <NetTabs on="tor" go={go} />
      <div className="body" style={{ paddingTop: 44 }}>
        <div style={{ marginBottom: 28 }}>
          <NotYet>Tor isn’t switched on yet. Nothing from this Mac or your agents goes through it, and the picture only shows how it will work.</NotYet>
        </div>
        <Circuit hops={torPath} />
        <div className="cols" style={{ marginTop: 44 }}>
          <section>
            <h2>Who goes dark</h2>
            <Toggle title="All traffic from this Mac" text="Slower, and nobody on the network sees your address" on={false} soon />
            {view.fleets.map((fleet) => (
              <Toggle key={fleet.agent} title={`${fleet.name} has an .onion address`} text="Off. It has none" on={false} soon />
            ))}
          </section>
          <aside>
            <h2>Your circuit</h2>
            <p className="soft" style={{ margin: "6px 0 14px" }}>None. Tor is off, so no circuit is in use.</p>
            <Btn label="New circuit" icon="refresh-cw" soon />
          </aside>
        </div>
      </div>
    </Screen>
  );
}
