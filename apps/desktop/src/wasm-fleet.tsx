import {
  ArrowLeft, ChevronRight, CircleCheck, CircleDashed, Clock, FolderOpen, Moon, OctagonX,
  PenLine, RefreshCw, Rocket, RotateCw,
} from "@bunker/ui/icons";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { clock, lanes, story } from "./agent-history";
import { type LifeView, Lifelines, SmallLife, span } from "./lifelines";
import { type AgentEvent, sourceWords } from "./wasm-bridge";
import type {
  DesktopBridge,
  WasmFleet,
  WasmFleetArgs,
  WasmFleetResult,
  WasmFleetSlot,
} from "./bridge";
import { WasmDraft } from "./wasm-draft";
import { WasmBuilder, builderErrors } from "./wasm-builder";
import { type SetupError, type SiteSelection, type WasmBuild, type WasmSetup, type WasmSetupResult, siteProbe } from "./wasm-setup";
import { AgentTab, agentTabs, stateWords, tabOf } from "./v2/agent-tabs";
import { GithubScreen, ReserveChoices, SiteScreen } from "./v2/deploy-ways";
import { Born } from "./v2/born";
import { CopyBtn, Ic, Part, Sheet, St, Tabs, unknown } from "./v2/kit";
import type { ScreenId } from "./v2/view";
import "./wasm-fleet.css";
import "./agent-pages.css";

const failures = {
  busy: "Your daemon is busy. Wait a moment, then check again.",
  denied: "Your daemon refused. Restart it, then check again.",
  unavailable: "Your daemon isn’t answering. Start it from the Bunker screen.",
  invalid: "Your daemon sent something this app can’t verify. Update both, then check again.",
  stale: "This agent changed in the meantime. Check its current state and try again.",
  unsupported: "Start the daemon from the Bunker screen. If agents are unavailable, update the app and daemon together.",
};
const setupFailures: Record<Exclude<SetupError, "cancelled">, string> = {
  ...builderErrors,
  busy: "This Mac is busy or low on resources. Wait for other work to finish or free memory, then try again.",
  denied: "The Mac refused this action. Return to this window and try again.",
  unavailable: "The signing tools are unavailable. Open the packaged Mac app and try again.",
  invalid: "Cannot verify this request. Choose the build folder again.",
  stale: "The selection has changed. Review the current details and try again.",
  input: "The public test input must match the text used to build the application.",
  owner: "Cannot verify this owner. Check the encrypted vault, its passphrase and the owner key.",
  node: "Start the daemon from the Bunker screen. If the command is unavailable, update the app and daemon together.",
  proof: "Couldn’t get three fresh proofs. Wait until every clone is ready and try again.",
  destination: "Choose a new folder name in a private local directory.",
  signing: "Signing failed. Check your passphrase and the release expiry before trying again.",
  site: "Choose the finished public folder with index.html. Check local links and remove hidden files, links to disk and private files.",
  viewer: "Couldn’t open the verified website. Check the package or the running clones and try again.",
  build:
    "Choose a compatible Mac build folder containing agent.wasm and its matching receipt.json.",
};
const progress = {
  list: "Checking your agents…",
  start: "Starting three clones…",
  stop: "Stopping the clones…",
  restart: "Restarting the clone…",
  remove: "Removing the agent…",
  inspect: "Checking the component and build receipt…",
  "site-pack": "Checking pages and local links, then packing the website…",
  "site-reserve": "Comparing this package with the daemon’s copy…",
  "site-preview": "Opening the verified package on this Mac…",
  "site-serve": "Requesting the signed website from its clones…",
  "new-owner": "Creating an encrypted owner vault…",
  "open-owner": "Verifying the owner vault…",
  release: "Preparing the clones and requesting your release signature…",
  resume: "Reviewing the existing release…",
  activate: "Collecting readiness proofs and requesting your activation signature…",
};
const states = {
  stopped: "Stopped",
  starting: "Starting",
  ready: "Ready",
  serving: "Alive",
  checking: "Checking",
  replacing: "Replacing",
  failed: "Failed",
};

// What the agents page last heard from the daemon, for the rest of the app.
export type AgentWatch = {
  fleets: WasmFleet[];
  events: AgentEvent[];
  // Milliseconds. Zero before the first answer.
  checked: number;
  failed: boolean;
};

function alive(fleet: WasmFleet) {
  return fleet.slots.filter((slot) => slot.state === "serving").length;
}

function view(fleet: WasmFleet, events: AgentEvent[], seen: number, fresh: boolean): LifeView {
  return {
    lanes: lanes(events, fleet.agent), from: fleet.created, to: fleet.expires,
    seen, fresh: fresh && fleet.running && seen < fleet.expires,
  };
}

function runtime(fleet: WasmFleet, seen: number) {
  return seen >= fleet.expires ? `Ended ${clock(fleet.expires)}` : `${span(fleet.expires - seen)} left`;
}

// The headline of an agent's page. It says alive only when all three clones
// answered in a list that is still fresh.
function headline(fleet: WasmFleet, fresh: boolean, expired: boolean, seen: number) {
  const { name } = fleet;
  if (!fresh) {
    return alive(fleet) > 0 && !expired
      ? `${name} was last seen alive at ${clock(seen)}`
      : `${name}, as last seen at ${clock(seen)}`;
  }
  if (expired) return `${name} ran out of runtime`;
  switch (fleet.state) {
    case "serving": return `${name} is alive`;
    case "degraded": return `${name} has ${alive(fleet)} of 3 clones alive`;
    case "starting": return fleet.active ? `${name} is waking up` : `${name} is getting ready`;
    case "ready": return `${name} is ready to go live`;
    case "stopped": return `${name} is resting`;
    case "prepared": return `${name} was never signed`;
    default: return name;
  }
}

function Trail({ at }: { at: number }) {
  return (
    <ol className="trail" aria-label="Steps">
      {["Bring it", "Reserve runtime", "Sign", "Alive"].map((step, index) => {
        const Icon = index < at ? CircleCheck : index === at ? PenLine : CircleDashed;
        return (
          <li key={step} aria-current={index === at ? "step" : undefined} className={index < at ? "done" : undefined}>
            <Icon aria-hidden="true" />
            {step}
          </li>
        );
      })}
    </ol>
  );
}

function State({ fleet, fresh, expired, seen }: { fleet: WasmFleet; fresh: boolean; expired: boolean; seen: number }) {
  if (!fresh) return <span className="st off"><Moon aria-hidden="true" />Seen {clock(seen)}</span>;
  if (expired) return <span className="st off"><Moon aria-hidden="true" />Ended</span>;
  switch (fleet.state) {
    case "serving": return <span className="st live"><CircleCheck aria-hidden="true" />3 alive</span>;
    case "degraded": return <span className="st stop"><OctagonX aria-hidden="true" />{alive(fleet)} of 3 alive</span>;
    case "ready": return <span className="st move"><PenLine aria-hidden="true" />Ready to go live</span>;
    case "starting": return <span className="st off"><CircleDashed aria-hidden="true" />Starting</span>;
    default: return <span className="st off"><Moon aria-hidden="true" />{stateWords[fleet.state]}</span>;
  }
}

function compact(id: string) {
  return `${id.slice(0, 10)}…${id.slice(-6)}`;
}

function Evidence({ fleet }: { fleet: WasmFleet }) {
  const fields = [
    ["Owner key", fleet.owner],
    ["Release SHA-256", fleet.release],
    ["WASM SHA-256", fleet.component],
    ["Agent ID", fleet.agent],
    ...fleet.slots.flatMap(({ slot, provider, spare }) => [
      [`Clone ${slot} key`, provider],
      ...(spare ? [[`Spare ${slot} key`, spare]] : []),
    ]),
  ];
  return (
    <details id="wasm-evidence">
      <summary>
        Review signed digests and provider keys
        <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
          <path d="m3 6 5 5 5-5" fill="none" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      </summary>
      <dl className="node-fields">
        {fields.map(([name, value]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </details>
  );
}

// One clone as a row of the drawn table. The node is always this Mac today,
// and nothing measures a region.
function Clone({
  agent,
  record,
  expired,
  stale,
  canRestart,
  restart,
}: {
  agent: string;
  record: WasmFleetSlot;
  expired: boolean;
  // The list is old. Say what was last seen, never what is.
  stale: boolean;
  canRestart: boolean;
  restart: () => void;
}) {
  const { slot, state, replacement, restarts } = record;
  const word = expired ? "Ended" : stale ? `Last seen ${states[state].toLowerCase()}` : states[state];
  const kind = expired || stale || state === "stopped" ? "off"
    : state === "serving" || state === "ready" ? "live"
    : state === "failed" ? "stop" : "wait";
  return (
    <tr
      id={`wasm-slot-${slot}`}
      data-state={expired ? "expired" : stale ? "stale" : state}
      data-replacement={replacement}
      data-restarts={restarts}
    >
      <td>{slot}</td>
      <td><span className="name">This Mac</span></td>
      <td className="soft">{unknown}</td>
      <td>
        {replacement ? "Its spare" : "You"}
        {restarts > 0 && <span className="soft"> · {restarts} {restarts === 1 ? "restart" : "restarts"}</span>}
      </td>
      <td><St kind={kind} label={word} /></td>
      <td style={{ textAlign: "right" }}>
        <button
          id={`wasm-restart-${slot}`}
          type="button"
          className="btn"
          aria-label={`Restart clone ${slot}`}
          disabled={!canRestart || state === "replacing" || state === "starting"}
          data-bunker-fleet="restart"
          data-bunker-agent={agent}
          data-bunker-slot={slot}
          onClick={restart}
        >
          <RotateCw aria-hidden="true" />
          Restart
        </button>
      </td>
    </tr>
  );
}

function readyToActivate(fleet: WasmFleet) {
  return fleet.state === "ready" && fleet.slots.every((slot) => !slot.replacement);
}

function guidance(fleet: WasmFleet, canSign: boolean) {
  if (fleet.slots.some((slot) => slot.problem === "capacity"))
    return "This Mac has no room for a clone right now. Free up memory or disk space, or connect power. Then restart the clone.";
  if (fleet.state === "expired")
    return "This release has expired. Sign a new one from its build folder to bring the agent back.";
  if (fleet.state === "prepared")
    return canSign ? "Review the original release and sign it before it expires." : "Open the packaged Mac app to review this unsigned release.";
  if (!fleet.running)
    return fleet.active
      ? "Start it to bring back three clones. They answer public requests until the release expires."
      : "Start it to collect proofs from three clones. Requests stay blocked until you sign activation.";
  if (!fleet.active) {
    if (!canSign) return "Open the packaged Mac app to sign the activation with your owner vault.";
    return readyToActivate(fleet)
      ? "All three clones proved that they work. Sign activation to let them answer public requests."
      : "Each clone checks the agent and runs its test before you can sign activation.";
  }
  const covered = fleet.slots.filter((s) => s.spare).length;
  if (!covered) return "This release has no signed spares, so a failed clone isn’t replaced.";
  return `If a clone fails, a signed spare takes its place. ${covered} of 3 clones have one.`;
}

export function WasmFleetPage({
  invoke,
  privateAction,
  askAgent,
  launchToken,
  setup,
  active: visible = true,
  createAgent = 0,
  focus,
  openWay,
  onWatch,
}: {
  invoke: NonNullable<DesktopBridge["wasmFleet"]>;
  privateAction?: DesktopBridge["privateAction"];
  askAgent?: DesktopBridge["askAgent"];
  launchToken?: ((agent: string) => void) | undefined;
  setup?: WasmSetup | undefined;
  active?: boolean;
  createAgent?: number;
  // Opens one agent's page, for a link from another screen.
  focus?: { agent: string; n: number } | undefined;
  // Opens one way to bring an agent, for a link from another screen.
  openWay?: { way: "site" | "github" | "deploy"; n: number } | undefined;
  onWatch?: ((watch: AgentWatch) => void) | undefined;
}) {
  const [fleets, setFleets] = useState<WasmFleet[]>();
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [selected, setSelected] = useState<string>();
  // The tab or sheet that is open on the selected agent's page.
  const [opened, setOpened] = useState<{ agent: string | undefined; screen: ScreenId }>({ agent: undefined, screen: "agent" });
  const tab = opened.agent === selected ? opened.screen : "agent";
  const setTab = (screen: ScreenId) => setOpened({ agent: selected, screen });
  const [choosing, setChoosing] = useState(false);
  // Which of the ways to bring an agent is open, if one has its own screen.
  const [way, setWay] = useState<"" | "ask" | "site" | "github">("");
  // The reservation was looked at, so the screen to sign is open.
  const [reserved, setReserved] = useState(false);
  const [born, setBorn] = useState<string>();
  const [creating, setCreating] = useState(false);
  const [release, setRelease] = useState<{ build: WasmBuild; input?: string; name?: string }>();
  const [site, setSite] = useState<SiteSelection>();
  const build = release?.build;
  useEffect(() => {
    if (!build) setReserved(false);
  }, [build]);
  const [owner, setOwner] = useState<string>();
  const [operation, setOperation] = useState<keyof typeof progress>();
  const [failure, setFailure] = useState<keyof typeof failures>();
  const [setupFailure, setSetupFailure] = useState<Exclude<SetupError, "cancelled">>();
  const [interrupted, setInterrupted] = useState(false);
  const [checked, setChecked] = useState(0);
  const [now, setNow] = useState(Date.now);
  const active = useRef(false);
  const pending = useRef(false);
  const lastCreate = useRef(0);

  const openBuilder = useCallback(() => {
    setSetupFailure(undefined);
    setInterrupted(false);
    setChoosing(false);
    setCreating(true);
  }, []);
  const chooseWay = useCallback(() => {
    setSetupFailure(undefined);
    setInterrupted(false);
    setWay("");
    setChoosing(true);
  }, []);

  const lastFocus = useRef(0);
  useEffect(() => {
    if (!focus || lastFocus.current === focus.n) return;
    lastFocus.current = focus.n;
    setChoosing(false);
    setSelected(focus.agent);
  }, [focus]);

  useEffect(() => {
    if (!setup || !visible || lastCreate.current === createAgent) return;
    lastCreate.current = createAgent;
    // Preserve the current review if the user switches back from Agents.
    if (!build && !operation && !creating) chooseWay();
  }, [setup, visible, createAgent, build, operation, creating, chooseWay]);

  const lastWay = useRef(0);
  useEffect(() => {
    if (!openWay || !setup || lastWay.current === openWay.n) return;
    lastWay.current = openWay.n;
    if (build || operation || creating) return;
    chooseWay();
    if (openWay.way !== "deploy") setWay(openWay.way);
  }, [openWay, setup, build, operation, creating, chooseWay]);

  const fleet = selected ? fleets?.find((f) => f.agent === selected) : undefined;

  const showFleets = useCallback((update: (old: WasmFleet[]) => WasmFleet[]) => {
    const time = Date.now();
    setChecked(time);
    setNow(time);
    setFailure(undefined);
    setFleets((old) => update(old ?? []));
  }, []);

  const showFleet = useCallback(
    (view: WasmFleet) => {
      setSelected(view.agent);
      showFleets((old) =>
        old.some((f) => f.agent === view.agent)
          ? old.map((f) => (f.agent === view.agent ? view : f))
          : [view, ...old],
      );
    },
    [showFleets],
  );

  async function prepare(
    ...args: ["inspect" | "new-owner" | "open-owner" | "site-pack"] |
      ["activate" | "release" | "resume" | "site-preview" | "site-reserve", string] |
      ["site-serve", string, string]
  ) {
    if (!setup || pending.current) {
      setInterrupted(true);
      return;
    }
    pending.current = true;
    setOperation(args[0]);
    setInterrupted(false);
    setSetupFailure(undefined);
    let response: WasmSetupResult;
    try {
      response = await setup(...args);
    } catch {
      response = { ok: false, error: "unavailable" };
    }
    pending.current = false;
    if (!active.current) return;
    setOperation(undefined);
    if (!response.ok) {
      if (response.error !== "cancelled") setSetupFailure(response.error);
      return;
    }
    if ("site" in response) {
      setSite(response.site);
      setOwner(undefined);
      setFailure(undefined);
    } else if ("build" in response) {
      setCreating(false);
      setChoosing(false);
      setRelease({ build: response.build, name: response.name, ...(response.build.website && { input: siteProbe }) });
      setOwner(undefined);
      setFailure(undefined);
    } else if ("owner" in response) {
      setOwner(response.owner);
    } else if ("fleet" in response) {
      setCreating(false);
      if (args[0] === "release") setSite(undefined);
      setRelease(undefined);
      setOwner(undefined);
      // The moment it comes alive gets its own screen, once the clones answer.
      if (args[0] === "activate") setBorn(response.fleet.agent);
      showFleet(response.fleet);
    }
  }

  const request = useCallback(
    async (args: WasmFleetArgs, quiet = false) => {
      const [action] = args;
      if (pending.current) {
        if (!quiet) setInterrupted(true);
        return;
      }
      pending.current = true;
      if (!quiet) {
        setOperation(action);
        setInterrupted(false);
        setSetupFailure(undefined);
      }
      let response: WasmFleetResult;
      try {
        response = await invoke(...args);
      } catch {
        response = { ok: false, error: "unavailable" };
      }
      pending.current = false;
      if (!active.current) return;
      setOperation(undefined);
      if (!response.ok) {
        if (response.error !== "cancelled" && !(quiet && response.error === "busy"))
          setFailure(response.error);
        return;
      }
      if ("fleets" in response) {
        const next = response.fleets;
        setEvents(response.events);
        showFleets(() => next);
      } else if (action === "remove") {
        const gone = response.fleet.agent;
        showFleets((old) => old.filter((f) => f.agent !== gone));
      } else {
        showFleet(response.fleet);
      }
    },
    [invoke, showFleet, showFleets],
  );

  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);

  // The story on Home and the foot of the sidebar read this page's answers,
  // so it keeps asking while another screen is open.
  const overview = !creating && !build;
  useEffect(() => {
    onWatch?.({ fleets: fleets ?? [], events, checked, failed: !!failure && failure !== "stale" });
  }, [onWatch, fleets, events, checked, failure]);
  useEffect(() => {
    if (!overview) return;
    const timer = window.setTimeout(() => void request(["list"]), 0);
    return () => window.clearTimeout(timer);
  }, [request, overview]);

  // Ask again while this page is open. An agent may start, stop or fail from
  // the command line, and the node itself may come back.
  useEffect(() => {
    if (!overview || operation) return;
    const poll = window.setInterval(() => {
      setNow(Date.now());
      void request(["list"], true);
    }, 3000);
    return () => window.clearInterval(poll);
  }, [operation, request, overview]);

  const seen = Math.floor(checked / 1000);
  const offline = !!failure && failure !== "stale";
  // A list is fresh for three missed polls. After that nothing here says alive.
  const fresh = !offline && checked > 0 && now - checked < 12_000;
  const expired = !!fleet && (fleet.state === "expired" || now >= fleet.expires * 1000);
  const busy = !!operation;
  const disabled = busy || offline;
  const told = useMemo(() => story(events), [events]);
  const newborn = fresh && born ? fleets?.find((f) => f.agent === born && f.state === "serving") : undefined;

  const notices = (
    <div className="wasm-notices">
      <div role="status">{operation && <p className="wasm-notice">{progress[operation]}</p>}</div>
      {interrupted && (
        <p role="alert" className="wasm-notice">
          A status check was in progress. Try your action again.
        </p>
      )}
      {failure && (
        <p role="alert" className="wasm-notice">
          {failures[failure]}
          {!build && (
            <button id="wasm-refresh" type="button" className="quiet" disabled={busy} onClick={() => void request(["list"])}>
              <RefreshCw aria-hidden="true" />
              Check again
            </button>
          )}
        </p>
      )}
      {setupFailure && (
        <p role="alert" className="wasm-notice">
          {setupFailures[setupFailure]}
        </p>
      )}
    </div>
  );
  const bring = setup && (
    <button
      id="wasm-inspect"
      type="button"
      disabled={busy}
      data-bunker-setup="inspect"
      onClick={() => void prepare("inspect")}
    >
      <FolderOpen aria-hidden="true" />
      Bring a build…
    </button>
  );
  const create = setup && (
    <button id="wasm-create" type="button" className="primary" disabled={busy} onClick={chooseWay}>
      <Rocket aria-hidden="true" />
      Deploy agent
    </button>
  );

  const leaveBuild = () => {
    if (build?.website && site?.component === build.component) {
      setChoosing(true);
      setWay("site");
    }
    setRelease(undefined);
    setOwner(undefined);
    setSetupFailure(undefined);
  };
  if (creating || build) {
    return (
      <section className="wasm-page" aria-labelledby="wasm-title">
        {/* The editor stays mounted, so it keeps its text during the review. */}
        {creating && setup && (
          <WasmBuilder
            visible={!build}
            setup={setup}
            onClose={() => setCreating(false)}
            onReview={(verified, input, name) => {
              setRelease({ build: verified, input, ...(name && { name }) });
              setOwner(undefined);
              setFailure(undefined);
            }}
          />
        )}
        {build && !reserved && (
          <>
            <header className="step-head">
              <h1 id="wasm-title">Reserve runtime for {release?.name ?? "your agent"}</h1>
              <p>How strong it is, how long it lives and who can reach it.</p>
            </header>
            <Trail at={1} />
            {notices}
            <Part>
              <ReserveChoices>
                <button type="button" id="wasm-continue" className="btn go big" onClick={() => setReserved(true)}>
                  Continue to sign
                </button>
                <button type="button" className="btn big" disabled={busy} onClick={leaveBuild}>
                  {creating ? "Back to editor" : build.website && site?.component === build.component ? "Back to website" : "Cancel"}
                </button>
              </ReserveChoices>
            </Part>
          </>
        )}
        {build && reserved && (
          <>
            <header className="step-head">
              <h1 id="wasm-title">Bring {release?.name ?? "your agent"} to life?</h1>
              <p>Your signature is the only approval it needs.</p>
            </header>
            <Trail at={2} />
            {notices}
            <WasmDraft
              key={build.receipt}
              build={build}
              initialInput={release?.input}
              owner={owner}
              busy={busy}
              onSetup={prepare}
              {...(release?.name ? { name: release.name } : {})}
              leave={() => setReserved(false)}
            />
          </>
        )}
      </section>
    );
  }
  if (newborn) {
    return <Born name={newborn.name} where="This Mac" open={() => { setBorn(undefined); setSelected(newborn.agent); }} />;
  }
  if (choosing && setup && (way === "site" || way === "github")) {
    const back = () => { setSetupFailure(undefined); setWay(""); };
    return (
      <div className="fleet-page" id="wasm-way" data-way={way}>
        <Part>{way === "site" ?
          <SiteScreen steps={<Trail at={0} />} back={back} busy={busy} site={site}
            notices={notices} prepare={prepare} /> :
          <GithubScreen steps={<Trail at={0} />} back={back} />}</Part>
      </div>
    );
  }
  if (choosing && setup) {
    return (
      <div className="fleet-page">
        <header className="head">
          <div>
            <h1 id="wasm-title">Deploy your agent</h1>
            <p>No gatekeepers. No approval. Bring it however you like.</p>
            <Trail at={0} />
          </div>
          <div className="row">
            <button type="button" disabled={busy} onClick={() => setChoosing(false)}>
              <ArrowLeft aria-hidden="true" />
              Your agents
            </button>
          </div>
        </header>
        {notices}
        <div className="body cols" style={{ gridTemplateColumns: "minmax(0,1fr) 350px" }}>
          <div>
            <div className="ways">
              <button type="button" id="wasm-ask" disabled={busy} onClick={() => setWay("ask")}>
                <Ic name="terminal" />
                <span><b>Ask Claude Code or Codex</b><span>They write it, build it and bring it here for you to sign</span></span>
                <ChevronRight aria-hidden="true" />
              </button>
              <button type="button" id="wasm-write" disabled={busy} onClick={openBuilder}>
                <Ic name="code" />
                <span><b>Write it here</b><span>C, Rust, TypeScript, JavaScript, Python or Go</span></span>
                <ChevronRight aria-hidden="true" />
              </button>
              <button type="button" id="wasm-site" disabled={busy} onClick={() => setWay("site")}>
                <Ic name="globe" />
                <span><b>Drop a website folder</b><span>Pack your site, preview it here and start three clones</span></span>
                <ChevronRight aria-hidden="true" />
              </button>
              <button type="button" id="wasm-github" disabled={busy} onClick={() => setWay("github")}>
                <Ic name="git-fork" />
                <span><b>Paste a GitHub link</b><span>Build a public project on this Mac and deploy it</span></span>
                <ChevronRight aria-hidden="true" />
              </button>
              <button type="button" id="wasm-bring" disabled={busy} data-bunker-setup="inspect" onClick={() => void prepare("inspect")}>
                <Ic name="package" />
                <span><b>Drop a WASM file</b><span>Bring an agent you already built with MoltBunker. Choose its build folder</span></span>
                <ChevronRight aria-hidden="true" />
              </button>
            </div>
            <p className="ways-note">Public agents only. Clones can read requests and replies.</p>
          </div>
          <aside>
            <Part>
              <h2>For AI agents</h2>
              <p className="soft" style={{ margin: "6px 0 14px" }}>Read the instructions. Reserve runtime. Clone yourself.</p>
              <div className="term"><span>bunker help</span></div>
              <div className="row" style={{ marginTop: 10 }}><CopyBtn text="bunker help" /></div>
            </Part>
          </aside>
        </div>
        {way === "ask" && (
          <Part>
            <Sheet label="Ask Claude Code or Codex" title="Ask Claude Code or Codex" close={() => setWay("")}
              text="Ask it to build an agent with MoltBunker. It runs these two commands in a terminal on this Mac, and the owner window asks you to sign. The agent then shows up under Your agents."
              actions={<><CopyBtn text="bunker new my-agent && bunker deploy ./my-agent" /><span className="grow" /><button type="button" className="btn go" onClick={() => setWay("")}><span>Done</span></button></>}>
              <div className="term" style={{ marginTop: 16 }}><span>bunker new my-agent<br />bunker deploy ./my-agent</span></div>
            </Sheet>
          </Part>
        )}
      </div>
    );
  }
  if (!fleet) {
    return (
      <div className="fleet-page">
        <header className="head">
          <div>
            <h1 id="wasm-title">Your agents</h1>
            <p>Every agent runs as three clones on this Mac. If one goes dark, a signed spare takes its place.</p>
          </div>
          <div className="row">{fleets?.length ? create : null}</div>
        </header>
        {notices}
        <div className="body">
          {fleets?.length ? (
            <ul className="agent-rows" aria-label="Agents on this Mac">
              {fleets.map((item) => {
                const over = item.state === "expired" || now >= item.expires * 1000;
                return (
                  <li key={item.agent}>
                    <button type="button" className="agent" data-agent={item.agent} onClick={() => setSelected(item.agent)}>
                      <span>
                        <span className="name">{item.name}</span> <span className="soft">agent</span>
                        <span className="soft line">Answers on {item.routes.join(", ")}</span>
                      </span>
                      <SmallLife view={view(item, events, seen, fresh && !over)} />
                      <span className="soft left">{runtime(item, Math.floor(now / 1000))}</span>
                      <State fleet={item} fresh={fresh} expired={over} seen={seen} />
                    </button>
                  </li>
                );
              })}
            </ul>
          ) : fleets || failure ? (
            <article className="wasm-empty">
              <h2>No agents on this Mac yet</h2>
              <p>
                {setup
                  ? "Write one here or bring a finished build. Sign it and three clones start on this Mac."
                  : "Open the packaged Mac app to deploy an agent. Agents that you deploy from the command line show up here."}
              </p>
              <div className="wasm-actions">
                {create}
                {bring}
              </div>
              <p>Public agents only. Clones can read requests and replies.</p>
            </article>
          ) : null}
        </div>
      </div>
    );
  }

  const mine = told.filter((item) => item.agent === fleet.agent);
  const trouble = [...mine].reverse().find((item) => item.kind === "dark" || item.kind === "escaped");
  const token = launchToken && (
    <button type="button" id="wasm-launch-token" disabled={busy || !fresh} onClick={() => launchToken(fleet.name)}>
      <Rocket aria-hidden="true" />
      Launch token
    </button>
  );
  const sub = [
    trouble?.kind === "escaped" ? `A clone went dark. It came back at ${clock(trouble.at)}.`
      : trouble ? `A clone went dark at ${clock(trouble.at)}.` : "",
    expired ? `Its runtime ended at ${clock(fleet.expires)}.` : `${span(fleet.expires - Math.floor(now / 1000))} of runtime left.`,
  ].filter(Boolean).join(" ");
  return (
    <div className="fleet-page">
      <section
        className="sky hero"
        id="wasm-record"
        aria-labelledby="wasm-title"
        data-agent={fleet.agent}
        data-release={fleet.release}
        data-running={fleet.running}
        data-active={fleet.active}
      >
        <header className="head">
          <div>
            <button type="button" className="quiet back" id="wasm-back" onClick={() => setSelected(undefined)}>
              <ArrowLeft aria-hidden="true" />
              Your agents
            </button>
            <h1 id="wasm-title" aria-live="polite">{headline(fleet, fresh, expired, seen)}</h1>
            <p>{sub}</p>
            {fresh && !expired && !fleet.active && fleet.state !== "prepared" && <Trail at={2} />}
          </div>
          {fleet.running ? (
            <div className="row">
              {token}
              <button
                type="button"
                id="wasm-stop"
                className="danger"
                data-bunker-fleet="stop"
                data-bunker-agent={fleet.agent}
                disabled={disabled}
                onClick={() => void request(["stop", fleet.agent])}
              >
                <OctagonX aria-hidden="true" />
                Stop
              </button>
              {fleet.active && !expired && (
                <button type="button" id="wasm-extend" className="primary" onClick={() => setTab("extend")}>
                  <Clock aria-hidden="true" />
                  Extend runtime
                </button>
              )}
              {setup && !fleet.active && !expired && (
                <button
                  type="button"
                  id="wasm-activate"
                  className="primary"
                  data-bunker-setup="activate"
                  data-bunker-agent={fleet.agent}
                  disabled={disabled || !readyToActivate(fleet)}
                  onClick={() => void prepare("activate", fleet.agent)}
                >
                  <PenLine aria-hidden="true" />
                  Sign to go live…
                </button>
              )}
            </div>
          ) : (
            <div className="row">
              {token}
              <button
                type="button"
                id="wasm-remove"
                data-bunker-fleet="remove"
                data-bunker-agent={fleet.agent}
                disabled={disabled}
                onClick={() => void request(["remove", fleet.agent])}
              >
                <Moon aria-hidden="true" />
                Retire…
              </button>
              {setup && fleet.state === "prepared" && !expired && (
                <button
                  type="button"
                  id="wasm-resume"
                  className="primary"
                  data-bunker-setup="resume"
                  data-bunker-agent={fleet.agent}
                  disabled={disabled}
                  onClick={() => void prepare("resume", fleet.agent)}
                >
                  <PenLine aria-hidden="true" />
                  Review release…
                </button>
              )}
              {fleet.state === "stopped" && !expired && (
                <button
                  type="button"
                  id="wasm-start"
                  className="primary"
                  data-bunker-fleet="start"
                  data-bunker-agent={fleet.agent}
                  disabled={disabled}
                  onClick={() => void request(["start", fleet.agent])}
                >
                  <Rocket aria-hidden="true" />
                  Start…
                </button>
              )}
            </div>
          )}
        </header>
        <Lifelines view={view(fleet, events, seen, fresh && !expired)} names={() => "This Mac"} />
      </section>
      <Tabs items={agentTabs} on={tabOf(tab)} go={(id) => setTab(id as ScreenId)} />
      {notices}
      <Part>
        <AgentTab screen={tab} go={setTab} fleet={fleet} fresh={fresh && !expired} privateAction={privateAction} askAgent={askAgent}
          openSite={setup && fleet.routes.length === 1 && fleet.routes[0] === "site"
            ? () => void prepare("site-serve", fleet.agent, fleet.release) : undefined} busy={busy} clones={
          <div className="cols">
            <section aria-label="Clones">
              <table>
                <thead><tr>
                  <th scope="col">Clone</th><th scope="col">Node</th><th scope="col">Region</th>
                  <th scope="col">Grew from</th><th scope="col">State</th><th scope="col"><span className="sr-only">Restart</span></th>
                </tr></thead>
                <tbody className="wasm-slots">
                  {fleet.slots.map((record) => (
                    <Clone
                      key={record.slot}
                      agent={fleet.agent}
                      record={record}
                      expired={expired}
                      stale={!fresh}
                      canRestart={fleet.running && !expired && !disabled}
                      restart={() => void request(["restart", fleet.agent, record.slot as 1 | 2 | 3])}
                    />
                  ))}
                </tbody>
              </table>
              <p className="soft" style={{ marginTop: 14 }}>
                {fresh
                  ? guidance(fleet, !!setup)
                  : "This is what the daemon last reported. Bunker can’t confirm it right now."}{" "}
                Checked at {new Date(checked).toLocaleTimeString([], { hour12: false })}.
              </p>
            </section>
            <aside id="wasm-where" aria-labelledby="wasm-where-title">
              <h2 id="wasm-where-title">Where to find it</h2>
              <p className="code" style={{ marginTop: 8 }}>bunker ask {fleet.name}</p>
              <p className="code soft" style={{ overflowWrap: "anywhere" }}>{fleet.routes.join(", ")}</p>
              <div className="row" style={{ marginTop: 10 }}><CopyBtn text={`bunker ask ${fleet.name}`} label="Copy command" /></div>
              <dl className="kv" style={{ marginTop: 18 }}>
                {fleet.source && <div id="wasm-source" style={{ display: "contents" }}><dt>Built from</dt><dd>{sourceWords(fleet.source)}</dd></div>}
                {fleet.follow && (
                  <div id="wasm-follow" style={{ display: "contents" }}>
                    <dt>Follows</dt><dd>{fleet.follow === "HEAD" ? "the main branch" : fleet.follow} on GitHub</dd>
                  </div>
                )}
                {fleet.update && (
                  <div id="wasm-update" style={{ display: "contents" }}>
                    <dt>New version</dt>
                    {fleet.updateBuilt ? (
                      <dd>
                        Commit {fleet.update.slice(fleet.update.indexOf("@") + 1).slice(0, 12)} is built and tested. It is not live.
                        To go live, from a terminal: <code>bunker retire {fleet.name}</code>, then{" "}
                        <code>bunker deploy https://{fleet.update.replace("@", "/tree/")}</code>
                      </dd>
                    ) : (
                      <dd>
                        Commit {fleet.update.slice(fleet.update.indexOf("@") + 1).slice(0, 12)} can’t be built on this Mac.{" "}
                        {fleet.name} keeps running as it is.
                      </dd>
                    )}
                  </div>
                )}
                <dt>Runtime ends</dt>
                <dd>{new Date(fleet.expires * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false })}</dd>
                <dt>Release</dt>
                <dd><code>{compact(fleet.release)}</code></dd>
              </dl>
              <Evidence fleet={fleet} />
            </aside>
          </div>
        } />
      </Part>
    </div>
  );
}
