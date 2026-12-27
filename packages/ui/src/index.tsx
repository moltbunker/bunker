import { Brand } from "./brand";
import type { Connection, NodeStatus } from "@bunker/schemas";
import { Bot, ChevronDown, CircleCheck, Cpu, Globe, LockKeyhole, Monitor, OctagonX, PackagePlus, Power, Settings, Shield, Wallet } from "lucide-react";
import { type ReactNode, useEffect, useRef, useState } from "react";

export { PlanSummary } from "./plan-summary";

export function NodeIllustration() {
  return (
    <svg className="node-art" viewBox="0 0 152 66" aria-hidden="true"
      fill="none" stroke="currentColor" strokeWidth="1.2" strokeLinejoin="round">
      <path opacity=".5" d="M24 24v-7q0-5 5-5h94q5 0 5 5v7M76 4v20" />
      <circle cx="76" cy="5" r="3" fill="var(--ground)" />
      {[24, 76, 128].map(x => (
        <g key={x} transform={`translate(${x} 39)`}>
          <path fill="var(--ground)" d="M-16 -7 0 -15 16 -7V10L0 18-16 10Z" />
          <path d="M-16 -7 0 1 16 -7M0 1V18M-12 3l7 3" />
          <circle cx="10" cy="7" r="1.5" fill="currentColor" />
        </g>
      ))}
    </svg>
  );
}

const offline = {
  "local-offline": [
    "Start your local node",
    "Choose Node → Start local node… from the Mac menu bar, or press ⌘⇧B. Review the profile and choose whether to run the paper index.",
  ],
  "local-starting": [
    "Starting your local node",
    "Waiting for the daemon to confirm its identity and permissions. You can keep this window open.",
  ],
  "local-failed": [
    "Start unconfirmed",
    "Choose Node → Reconnect to check for a running node. If it stays offline, check the app and profile permissions before trying again.",
  ],
  paused: ["Reconnect paused", "Start the daemon, then choose Reconnect from the Node menu."],
  unconfigured: [
    "No profile selected",
    "Launch Bunker with --profile and the absolute path of your local node directory.",
  ],
  connecting: [
    "Checking the local node",
    "Bunker is verifying the daemon and your desktop permissions.",
  ],
  unavailable: [
    "Waiting for the daemon",
    "Start bunkerd with the same profile. Bunker will reconnect automatically.",
  ],
  timeout: [
    "The node took too long",
    "Bunker will retry the connection. Check that the local daemon is responding.",
  ],
  denied: [
    "Connection refused",
    "Check the selected profile, ownership and permissions before reopening Bunker.",
  ],
  incompatible: [
    "Incompatible response",
    "Check that the desktop and daemon support the same control protocol, then reopen Bunker.",
  ],
  native: [
    "Local connector missing",
    "Reinstall the desktop app for this operating system and processor.",
  ],
};
const labels = {
  ready: "Node ready",
  draining: "Draining jobs",
  recovering: "Restoring state",
  degraded: "Node degraded",
};

function Snapshot({ status }: { status: NodeStatus }) {
  return (
    <>
      <p className="node-status online">Connected</p>
      <h2>{labels[status.state]}</h2>
      <dl className="node-counts">
        <div>
          <dt>{status.reservedSlots === undefined ? "Jobs + reserved slots" : "Active jobs"}</dt>
          <dd>{status.activeJobs}</dd>
        </div>
        {status.reservedSlots !== undefined && (
          <div>
            <dt>Reserved slots</dt>
            <dd>{status.reservedSlots}</dd>
          </div>
        )}
        <div>
          <dt>Peers</dt>
          <dd>{status.connectedPeers}</dd>
        </div>
      </dl>
    </>
  );
}

export type ShellPage = "home" | "agents" | "creations" | "network" | "provide" | "wallet" | "settings";

// What the foot of the sidebar says on every screen. The words carry the
// meaning, and the tone only repeats it.
export type ShellFoot = { tone: "live" | "off" | "stop"; label: string; sub: string };

type Section = "settings" | "overview" | "agents" | "review" | "developer" | "launch" | "limits";

export function NodeConsole({
  platform,
  macWindow = false,
  connection = { state: "unconfigured" },
  home,
  foot,
  review,
  launch,
  paper,
  provider,
  agents,
  developer,
  wasm,
  route,
  onPage,
  creations,
  network,
  provide,
  wallet,
  settings,
  overlay,
}: {
  platform: string;
  macWindow?: boolean;
  connection?: Connection;
  home?: ((go: (page: ShellPage) => void, deploy: () => void) => ReactNode) | undefined;
  foot?: ShellFoot | undefined;
  review?: ReactNode;
  launch?: ReactNode;
  paper?: ReactNode;
  provider?: ReactNode;
  agents?: ReactNode | ((create: () => void) => ReactNode);
  developer?: ReactNode;
  wasm?: ReactNode | ((visible: boolean, createAgent: number) => ReactNode);
  // The page to show, when the caller keeps the route. onPage hears every
  // choice in the menu.
  route?: ShellPage | undefined;
  onPage?: ((page: ShellPage) => void) | undefined;
  // The newer pages. With `network` the launch page moves into Settings,
  // and `provide` stands in for `provider`.
  creations?: ReactNode;
  network?: ReactNode;
  provide?: ReactNode;
  wallet?: ReactNode;
  // The Settings page. It is handed the links to the older pages, to put
  // where it wants them.
  settings?: ((more: ReactNode) => ReactNode) | undefined;
  // A screen that covers the whole window, the menu included.
  overlay?: ReactNode;
}) {
  const [chosen, choose] = useState<ShellPage>(home ? "home" : "settings");
  const page = route ?? chosen;
  function setPage(next: ShellPage) {
    choose(next);
    onPage?.(next);
  }
  const [section, setSection] = useState<Section>(settings ? "settings" : "overview");
  const navigation = useRef<HTMLElement>(null);
  const [createAgent, requestAgent] = useState(0);
  function openWasm(create: boolean) {
    if (create) requestAgent((previous) => previous + 1);
    setPage("agents");
  }
  function go(next: ShellPage) {
    if (next === "agents") openWasm(false);
    else setPage(next);
  }
  // One group. An entry shows only when this profile can use it.
  const destinations = [
    { key: "home", id: "home-tab", label: "Bunker", icon: Shield, enabled: home },
    { key: "agents", id: "wasm-tab", label: "Agents", icon: Bot, enabled: wasm },
    { key: "creations", id: "creations-tab", label: "Creations", icon: PackagePlus, enabled: creations },
    { key: "network", id: "launch-tab", label: "Network", icon: Globe, enabled: network ?? launch },
    { key: "provide", id: "provider-tab", label: "Provide", icon: Cpu, enabled: provide ?? provider },
    { key: "wallet", id: "wallet-tab", label: "Wallet", icon: Wallet, enabled: wallet },
    { key: "settings", id: "settings-tab", label: "Settings", icon: Settings, enabled: true },
  ] as const;
  const sections = [
    { key: "settings", id: "settings-part-tab", label: "Settings", enabled: settings },
    { key: "overview", id: "overview-tab", label: "This computer", enabled: true },
    { key: "agents", id: "agents-tab", label: "Security", enabled: agents },
    { key: "review", id: "review-tab", label: "Plan review", enabled: review },
    { key: "developer", id: "developer-tab", label: "Console", enabled: developer },
    { key: "launch", id: "launch-part-tab", label: "Launch", enabled: network && launch },
    { key: "limits", id: "limits-tab", label: "Limits", enabled: provide && provider },
  ] as const;
  const active = destinations.some(item => item.key === page && item.enabled) ? page : "settings";
  const part = sections.some(item => item.key === section && item.enabled) ? section : settings ? "settings" : "overview";
  const menu = destinations.filter(item => item.enabled).length > 1;
  useEffect(() => {
    const nav = navigation.current;
    if (nav && nav.scrollWidth > nav.clientWidth) {
      nav.querySelector(`[data-page="${active}"]`)?.scrollIntoView({ block: "nearest", inline: "nearest" });
    }
  }, [active]);
  return (
    <main className="node-console" data-mac={macWindow}>
      <aside className="side">
        <header className="title-strip">
          <span className="drag-space" aria-hidden="true" />
        </header>
        <Brand name="MoltBunker" />
        {menu && (
          <nav ref={navigation} aria-label="Main" className="workspace-nav">
            {destinations.map(({ key, id, label, icon: Icon, enabled }) => enabled ? (
              <button type="button" key={key} id={id} data-page={key}
                aria-label={label} title={label}
                aria-current={active === key ? "page" : undefined}
                onClick={() => go(key)}>
                <Icon size={16} aria-hidden="true" />
                <span>{label}</span>
              </button>
            ) : null)}
          </nav>
        )}
        {foot && (
          <button type="button" className="side-end" id="daemon-state" data-tone={foot.tone} onClick={() => setPage("settings")}>
            <span className="side-state">
              {foot.tone === "live" ? <CircleCheck size={15} aria-hidden="true" />
                : foot.tone === "stop" ? <OctagonX size={15} aria-hidden="true" /> : <Power size={15} aria-hidden="true" />}
              {foot.label}
            </span>
            <span className="side-sub">{foot.sub}</span>
          </button>
        )}
      </aside>
      <div className="workspace">
      <div className="main-drag" aria-hidden="true" />
      {home && active === "home" && home(go, () => openWasm(true))}
      <div hidden={active !== "settings"}>
      {part !== "settings" && sections.filter(item => item.enabled).length > 1 && (
        <nav className="tabs" aria-label="Sections">
          {sections.map(({ key, id, label, enabled }) => enabled ? (
            <button type="button" key={key} id={id} className="quiet"
              aria-current={part === key ? "page" : undefined} onClick={() => setSection(key)}>
              {label}
            </button>
          ) : null)}
        </nav>
      )}
      <section aria-labelledby="node-title" hidden={part !== "overview"}>
        <h1 id="node-title">This computer</h1>
        <article>
          <div className="node-overview">
            <NodeIllustration />
            <div role="status">
              {connection.state === "online" ? (
                <Snapshot status={connection.status} />
              ) : (
                <>
                  <p className="node-status">
                    {connection.state === "connecting" || connection.state === "local-starting" ? "Connecting" : "Disconnected"}
                  </p>
                  <h2>{offline[connection.state][0]}</h2>
                  <p>{offline[connection.state][1]}</p>
                </>
              )}
            </div>
          </div>
          <p className="platform">
            <Monitor size={15} aria-hidden="true" />
            {platform}
          </p>
          <details>
            <summary>
              <LockKeyhole size={16} aria-hidden="true" /> Connection details{" "}
              <ChevronDown size={18} aria-hidden="true" />
            </summary>
            {connection.state === "online" && (
              <dl className="node-fields">
                <div>
                  <dt>Profile ID</dt>
                  <dd>{connection.status.profile}</dd>
                </div>
                <div>
                  <dt>Generation</dt>
                  <dd>{connection.status.generation}</dd>
                </div>
                <div>
                  <dt>Event cursor</dt>
                  <dd>{connection.status.cursor}</dd>
                </div>
                <div>
                  <dt>Desktop access</dt>
                  <dd>Status, watch, plan and inspect{connection.status.localPaper && ", local paper queries"}</dd>
                </div>
              </dl>
            )}
            {connection.state === "online" && (
              <p>
                {connection.status.reservedSlots === undefined
                  ? "This daemon reports one combined total for active jobs and reserved provider slots."
                  : "Active jobs include public reads. Reserved slots are capacity held for provider leases."}
              </p>
            )}
            <p>
              The app connects over a private Unix socket. Closing this window leaves the daemon
              and its agents running.
            </p>
          </details>
        </article>
        {paper}
      </section>
      {review && <div hidden={part !== "review"}>{review}</div>}
      {active === "settings" && part === "agents" && (typeof agents === "function" ? agents(() => openWasm(true)) : agents)}
      {active === "settings" && part === "developer" && developer}
      {active === "settings" && part === "launch" && launch}
      {active === "settings" && part === "limits" && provider}
      {part === "settings" && settings?.(
        <nav className="more" aria-label="More settings">
          {sections.map(({ key, id, label, enabled }) => enabled && key !== "settings" ? (
            <button type="button" key={key} id={id} className="btn" onClick={() => setSection(key)}>{label}</button>
          ) : null)}
        </nav>,
      )}
      </div>
      {active === "creations" && creations}
      {active === "network" && (network ?? launch)}
      {/* Mounted from the start: Home and the sidebar read what it hears. */}
      {wasm && (
        <div hidden={active !== "agents"}>
          {typeof wasm === "function" ? wasm(active === "agents", createAgent) : wasm}
        </div>
      )}
      {active === "provide" && (provide ?? provider)}
      {active === "wallet" && wallet}
      </div>
      {overlay}
    </main>
  );
}
