import { usePlatformLabel } from "@bunker/hooks";
import { type Connection, connection } from "@bunker/schemas";
import { NodeConsole, type ShellFoot, type ShellPage } from "@bunker/ui";
import "@bunker/ui/theme.css";
import "@bunker/ui/style.css";
import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import type { DesktopBridge } from "./bridge";
import { Launch } from "./launch";
import { LocalPaper } from "./local-paper";
import { PlanReview } from "./plan-review";
import { Provider } from "./provider";
import { Agents } from "./agents";
import { Developer } from "./developer";
import { census, clock } from "./agent-history";
import { type Daemon, Home } from "./home";
import { type AgentWatch, WasmFleetPage } from "./wasm-fleet";
import { Creations } from "./v2/creations";
import { Splash, Welcome } from "./v2/first-run";
import { KitPage } from "./v2/kit-screens";
import { MenuBar } from "./v2/menubar";
import { NetworkPage } from "./v2/network";
import { ProvidePage } from "./v2/provide";
import { SettingsPage } from "./v2/settings";
import { type ScreenId, type View, pageOf } from "./v2/view";
import { WalletPage } from "./v2/wallet";

declare const __BUNKER_VERSION__: string | undefined;
const version = typeof __BUNKER_VERSION__ === "string" ? __BUNKER_VERSION__ : "";

// The screen each menu entry opens.
const mains: Record<ShellPage, ScreenId> = {
  home: "home", agents: "agents", creations: "creations", network: "network", provide: "provide", wallet: "wallet", settings: "settings",
};

declare global {
  interface Window {
    bunker?: DesktopBridge;
  }
}

const bridge = window.bunker;

// One word for the daemon, from the last status this window was given.
function daemonOf(state: Connection["state"]): Daemon {
  switch (state) {
    case "online": return "live";
    case "local-starting":
    case "connecting": return "starting";
    case "paused": return "paused";
    case "unconfigured":
    case "local-offline":
    case "local-failed":
    case "unavailable": return "off";
    default: return "silent";
  }
}

function App() {
  const platform = usePlatformLabel(bridge?.platform);
  const fleet = bridge?.platform === "darwin" && bridge.wasmFleet;
  const [snapshot, setSnapshot] = useState<Connection>({
    state: bridge ? "connecting" : "unconfigured",
  });
  const [watch, setWatch] = useState<AgentWatch>({ fleets: [], events: [], checked: 0, failed: false });
  const [focus, setFocus] = useState<{ agent: string; n: number }>();
  const [screen, setScreen] = useState<ScreenId>(fleet ? "home" : "settings");
  const [openWay, setOpenWay] = useState<{ way: "site" | "github" | "deploy"; n: number }>();
  const [sourceAgent, setSourceAgent] = useState<string>();
  // What covers the window as it opens: the splash, then on a Mac that
  // never ran a daemon the welcome.
  const [cover, setCover] = useState<"" | "splash" | "welcome">(fleet ? "splash" : "");
  // In the first window after the app starts the splash stays until its
  // opening has played, or until it is pressed. Without motion there is
  // nothing to wait for.
  const [played, setPlayed] = useState(() => !bridge?.appStart || window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  useEffect(() => {
    if (played) return;
    const timer = setTimeout(() => setPlayed(true), 3300);
    return () => clearTimeout(timer);
  }, [played]);
  const show = useCallback((next: ScreenId) => {
    setCover(next === "welcome" ? "welcome" : "");
    if (next === "site" || next === "github" || next === "deploy")
      setOpenWay((old) => ({ way: next, n: (old?.n ?? 0) + 1 }));
    setScreen(next);
  }, []);
  useEffect(() => bridge?.onShowScreen?.(show), [show]);
  useEffect(() => {
    if (played && snapshot.state !== "connecting") setCover((old) => (old === "splash" ? (bridge?.firstRun ? "welcome" : "") : old));
  }, [played, snapshot.state]);
  // Unix seconds: when the daemon last answered, and when a clone last did.
  const [lastOnline, setLastOnline] = useState(0);
  const [lastAlive, setLastAlive] = useState(0);
  const hear = useCallback((next: AgentWatch) => {
    setWatch(next);
    if (!next.failed && census(next.fleets).alive > 0) setLastAlive(Math.floor(next.checked / 1000));
  }, []);
  useEffect(() => {
    if (snapshot.state === "online") setLastOnline(Math.floor(Date.now() / 1000));
  }, [snapshot]);
  useEffect(() => {
    if (!bridge) return;
    let cancelled = false;
    let timer: number | undefined;
    async function refresh(client: DesktopBridge) {
      try {
        const next = connection.parse(await client.getStatus());
        if (!cancelled) setSnapshot(next);
      } catch {
        if (!cancelled) setSnapshot({ state: "unavailable" });
      }
      if (!cancelled) timer = window.setTimeout(() => refresh(client), 1000);
    }
    void refresh(bridge);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, []);
  const daemon = daemonOf(snapshot.state);
  const checked = Math.floor(watch.checked / 1000);
  // A list is fresh for three missed polls. After that nothing says alive.
  const fresh = daemon === "live" && !watch.failed && watch.checked > 0 && Date.now() - watch.checked < 12_000;
  const { alive, clones } = census(watch.fleets);
  const foot: ShellFoot =
    daemon === "live" ? {
      tone: "live", label: "Daemon live",
      sub: !fresh ? (checked ? `Checked ${clock(checked)}` : "Checking…")
        : alive ? `${alive} ${alive === 1 ? "clone" : "clones"}, this Mac`
        : clones ? `0 of ${clones} clones alive` : "No clones yet",
    }
    : daemon === "starting" ? { tone: "off", label: "Daemon starting", sub: "Checking…" }
    : daemon === "paused" ? { tone: "off", label: "Paused", sub: "This Mac is locked" }
    : daemon === "silent" ? { tone: "stop", label: "Daemon silent", sub: "Open Settings" }
    : { tone: "off", label: "Daemon off", sub: lastOnline ? `Last seen ${clock(lastOnline)}` : "Not running" };
  const view: View = { daemon, fresh, checked, fleets: watch.fleets, events: watch.events, connection: snapshot, bridge };
  const page = pageOf[screen] ?? "home";
  // The screen a page shows: its own, or its main one while another page is open.
  const at = (name: ShellPage) => (page === name ? screen : mains[name]);
  return (
    <NodeConsole
      route={fleet ? page : undefined}
      onPage={(next) => { setSourceAgent(undefined); setScreen(mains[next]); }}
      creations={fleet && bridge?.creations && <Creations view={view} go={show} call={bridge.creations} sourceAgent={sourceAgent} />}
      network={fleet && <NetworkPage screen={at("network")} go={show} view={view} />}
      provide={fleet && bridge && <ProvidePage screen={at("provide")} go={show} view={view} />}
      wallet={fleet && <WalletPage screen={at("wallet")} go={show} view={view} />}
      settings={fleet ? (more) => (["kit", "kitcheck", "restore"].includes(at("settings"))
        ? <KitPage screen={at("settings")} go={show} view={view} />
        : <SettingsPage screen={at("settings")} go={show} view={view} version={version} more={more} />) : undefined}
      overlay={cover === "splash" ? <Splash open={() => setCover(bridge?.firstRun ? "welcome" : "")} />
        : cover === "welcome" ? <Welcome go={show} view={view} /> : undefined}
      platform={platform}
      foot={fleet ? foot : undefined}
      home={fleet ? ((go, deploy) => (
        <Home
          daemon={daemon}
          watch={{ events: watch.events, checked, fresh }}
          lastAlive={lastAlive}
          canStart={snapshot.state === "local-offline" || snapshot.state === "local-failed"}
          startNode={bridge?.startNode}
          deploy={bridge?.wasmSetup ? deploy : undefined}
          settings={() => go("settings")}
          open={(item) => {
            const agent = item.agent;
            if (agent && watch.fleets.some((f) => f.agent === agent)) setFocus((old) => ({ agent, n: (old?.n ?? 0) + 1 }));
            go(item.about === "This Mac" ? "settings" : "agents");
          }}
        />
      )) : undefined}
      macWindow={bridge?.platform === "darwin"}
      connection={snapshot}
      paper={bridge && snapshot.state === "online" && snapshot.status.localPaper === true &&
        <LocalPaper key={`${snapshot.status.profile}/${snapshot.status.generation}`} connection={snapshot} client={bridge} />}
      developer={bridge?.platform === "darwin" && <Developer client={bridge} />}
      wasm={fleet && ((visible, create) =>
        <WasmFleetPage invoke={fleet} setup={bridge?.wasmSetup} privateAction={bridge?.privateAction} askAgent={bridge?.askAgent}
          launchToken={bridge?.creations ? (agent) => { setSourceAgent(agent); show("creations"); } : undefined}
          active={visible} createAgent={create}
          focus={focus} openWay={openWay} onWatch={hear} />)}
      agents={bridge && ((create) => <Agents client={bridge} connection={snapshot}
        onCreate={fleet && bridge.wasmSetup ? create : undefined} />)}
      provider={bridge && <Provider client={bridge} connection={snapshot} />}
      review={bridge && <PlanReview client={bridge} connection={snapshot} />}
      launch={bridge && <Launch client={bridge} connection={snapshot} />}
    />
  );
}

const root = document.getElementById("root");
if (!root) throw new Error("Missing renderer root");
createRoot(root).render(
  <StrictMode>
    {window.location.search === "?menu" ? <MenuBar /> : <App />}
  </StrictMode>,
);
