import type { Connection } from "@bunker/schemas";
import { type CSSProperties, useCallback, useId, useLayoutEffect, useState } from "react";
import type { DesktopBridge, PlanPreviewError, ProviderView } from "../bridge";
import type { Daemon } from "../home";
import { observeProvider } from "../provider";
import { Btn, Cap, Head, NotYet, Screen, Sheet, soonTitle, Table, Tabs, Toggle, unknown } from "./kit";
import type { PageProps } from "./view";

// The Provide screens. The Power meters are real: they show the limits this
// Mac lends under and how much of each is held now. Earnings, the agents
// living here, staking and reputation have nothing behind them yet.

type Client = Pick<DesktopBridge, "getProviderStatus" | "onReadInvalidated">;
type Session = Parameters<typeof observeProvider>[1];
export type Reading = Extract<ProviderView, { ok: true }>;

const PRO = [["provide", "Power"], ["staking", "Staking"]] as const;
const TIERS = [["Starter", 18], ["Bronze", 32], ["Silver", 46], ["Gold", 60], ["Platinum", 74]] as const;
// The first step of the stairs and its stake, set in dollars.
const FIRST = { name: "Starter", stake: "$30" };

// Why the daemon takes no new work.
const reasons: Record<Reading["reason"], string> = {
  ready: "Taking work",
  disabled: "New jobs disabled",
  battery: "Paused on battery",
  telemetry: "Host readings unavailable",
  sleep: "Waiting for wake",
  memory: "Memory pressure",
  disk: "Storage pressure",
  capacity: "Capacity in use",
  draining: "Draining",
};

const silent: Record<Daemon, string> = {
  live: "Not known yet",
  starting: "Waking your daemon",
  paused: "Paused while this Mac is locked",
  off: "Your daemon is off",
  silent: "Your daemon isn’t answering",
};

// A read that failed this way may pass the next time it is asked.
const passing: ReadonlySet<PlanPreviewError> = new Set(["busy", "stale", "timeout", "unavailable"]);

// Asks the daemon what it lends and holds, with the reader the limits page
// uses: one read at a time, a new one when a read is invalidated and when the
// answer is 15 seconds old. An answer stays up two seconds longer, so the
// meters don't blink while the next one is on its way. A failed read or a
// disconnect takes it down at once.
export function watchPower(
  client: Client, session: Session, show: (reading: Reading | undefined) => void, events: EventTarget, visible: () => boolean,
) {
  let asking = false;
  let grace: ReturnType<typeof setTimeout> | undefined;
  let again: ReturnType<typeof setInterval> | undefined;
  function drop() {
    clearTimeout(grace);
    grace = undefined;
    show(undefined);
  }
  const observer = observeProvider(
    {
      getProviderStatus: () => client.getProviderStatus(),
      onReadInvalidated: (heard) => client.onReadInvalidated(() => {
        drop();
        heard();
      }),
    },
    session,
    (view) => {
      clearInterval(again);
      again = undefined;
      if (view?.ok) {
        asking = false;
        clearTimeout(grace);
        grace = undefined;
        show(view);
      } else if (view && asking) {
        asking = false;
        drop();
        // This screen has no Refresh button, so it asks again by itself,
        // well inside the twelve reads a minute the app allows.
        if (passing.has(view.error)) again = setInterval(() => observer.refresh(), 15_000);
      } else {
        // Either the answer has turned 15 seconds old or a new read began.
        asking ||= !view;
        grace ??= setTimeout(drop, 2_000);
      }
    },
    events,
    visible,
  );
  return () => {
    clearTimeout(grace);
    clearInterval(again);
    observer.close();
  };
}

// A reading counts only for the daemon that is connected now.
export function current(heard: ProviderView | undefined, connection: Connection): Reading | undefined {
  if (!heard?.ok || connection.state !== "online") return undefined;
  const { profile, generation } = connection.status;
  return heard.profile === profile && heard.generation === generation && Object.hasOwn(reasons, heard.reason) ? heard : undefined;
}

function size(bytes: number) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let unit = 0;
  while (bytes >= 1024 && unit < units.length - 1) {
    bytes /= 1024;
    unit++;
  }
  return `${(Math.round(bytes * 10) / 10).toLocaleString("en-US")} ${units[unit]}`;
}

function Held({ name, held, limit, show }: {
  name: string; held: number | undefined; limit: number | undefined; show: (value: number) => string;
}) {
  if (held === undefined || limit === undefined) return <Cap name={name} text={unknown} />;
  if (limit === 0) return <Cap name={name} text="Off" />;
  return <Cap name={name} mine={Math.min(100, (held / limit) * 100)} text={`${show(held)} of ${show(limit)}`} />;
}

export function Power({ reading }: { reading: Reading | undefined }) {
  return (
    <section className="sec" style={{ marginTop: 24 }}>
      <div className="between">
        <h2>Power</h2>
        <span className="key" style={{ "--c": "var(--ink)" } as CSSProperties}>Held now</span>
      </div>
      <Cap name="CPU" text={unknown} />
      <Held name="Memory" held={reading?.heldMemoryBytes} limit={reading?.memoryBytes} show={size} />
      <Held name="Storage" held={reading?.heldStorageBytes} limit={reading?.storageBytes} show={size} />
      <Held name="Job slots" held={reading?.heldJobs} limit={reading?.maxJobs} show={String} />
      <Held name="Traffic" held={reading?.heldTrafficBytesPerSecond} limit={reading?.trafficBytesPerSecond} show={(n) => `${size(n)}/s`} />
    </section>
  );
}

// The switch shows what the daemon last said. Nothing in the app changes it.
// Pointing at the words tells why the daemon takes no new work.
export function Taking({ reading, daemon }: { reading: Reading | undefined; daemon: Daemon }) {
  const words = useId();
  const taking = reading?.reason === "ready";
  return (
    <label className="row">
      <b id={words} style={{ fontWeight: 600 }} title={reading && !taking ? reasons[reading.reason] : undefined}>
        {taking ? "Taking work" : reading ? "Not taking work" : silent[daemon]}
      </b>
      <input type="checkbox" className="switch" checked={taking} disabled readOnly
        title={soonTitle} aria-label="Taking work" aria-describedby={words} />
    </label>
  );
}

function Sections({ on, go }: { on: "provide" | "staking"; go: PageProps["go"] }) {
  return <Tabs items={PRO} on={on} go={(id) => go(id === "staking" ? "staking" : "provide")} />;
}

function useReading(client: Client | undefined, connection: Connection) {
  const [heard, setHeard] = useState<Reading>();
  const status = connection.state === "online" ? connection.status : undefined;
  // The daemon answers this read only while it is ready or draining.
  const state = status?.state === "ready" || status?.state === "draining" ? status.state : undefined;
  const profile = status?.profile;
  const generation = status?.generation;
  useLayoutEffect(() => {
    if (!client || !state || profile === undefined || generation === undefined) return undefined;
    const stop = watchPower(client, { profile, generation }, setHeard, window, () => document.visibilityState === "visible");
    return () => {
      stop();
      setHeard(undefined);
    };
  }, [client, state, profile, generation]);
  return current(heard, connection);
}

function PowerTab({ go, view }: Pick<PageProps, "go" | "view">) {
  const reading = useReading(view.bridge, view.connection);
  return (
    <>
      <Head title="Lend runtime power. Earn BUNKER." text="Agents pay to live on your Mac. You decide how much it gives."
        actions={<Taking reading={reading} daemon={view.daemon} />} />
      <Sections on="provide" go={go} />
      <div className="body cols">
        <div>
          <NotYet>
            Earnings, the agents living on your Mac and the step-back switches aren’t switched on yet, so nothing about them is live. Power comes from your daemon, and its limits are changed from the menu bar.
          </NotYet>
          <Power reading={reading} />
          <section className="sec">
            <h2>Living on your Mac</h2>
            <Table head={["Agent", "Size", "Until", "Earns"]} rows={[]} empty="Nothing yet" />
          </section>
        </div>
        <aside>
          <section className="sec">
            <h2>Earned in 30 days</h2>
            <p className="big" style={{ fontSize: 34, lineHeight: "42px", marginTop: 4 }}>{unknown}</p>
            <p className="soft">Nothing yet</p>
            <div className="days" role="img" aria-label="No daily earnings yet" />
            <div className="between small soft" style={{ marginTop: 6 }}><span>30 days ago</span><span>Today</span></div>
          </section>
          <section className="sec">
            <h2>Step back when</h2>
            <Toggle title="On battery" text="Your daemon does this already" on soon />
            <Toggle title="Low memory" text="Your daemon does this already" on soon />
            <Toggle title="Outside hours you set" on={false} soon />
          </section>
        </aside>
      </div>
    </>
  );
}

function StakingTab({ go }: Pick<PageProps, "go">) {
  return (
    <>
      <Head title={`No stake yet. ${FIRST.name} is first.`} text="Stake BUNKER to host agents. A bigger stake brings more work to your Mac."
        actions={<Btn label={`Go ${FIRST.name}`} icon="coins" kind="go" onClick={() => go("stake")} />} />
      <Sections on="staking" go={go} />
      <div className="body cols">
        <section>
          <NotYet>Staking and reputation aren’t switched on yet. Nothing is staked, and nothing on this screen is live.</NotYet>
          <ol className="stairs" style={{ marginTop: 56 }}>
            {TIERS.map(([tier, height]) => <li key={tier} style={{ "--h": `${height}%` } as CSSProperties}><b>{tier}</b></li>)}
          </ol>
        </section>
        <aside>
          <section className="sec">
            <h2>Your stake</h2>
            <p className="big" style={{ fontSize: 34, lineHeight: "42px", marginTop: 4 }}>None</p>
            <p className="soft">Nothing staked.</p>
            <div style={{ marginTop: 14 }}><Btn label="Unstake" icon="arrow-up-right" soon /></div>
            <p className="small soft" style={{ marginTop: 8 }}>Unstaking takes 14 days.</p>
          </section>
          <section className="sec">
            <h2>Reputation</h2>
            <p className="big" style={{ fontSize: 34, lineHeight: "42px", marginTop: 4 }}>{unknown}</p>
            <p className="soft">No record yet. Answering on time builds it. Going dark lowers it.</p>
          </section>
          <section className="sec">
            <h2>What you can lose</h2>
            <p className="soft">Going dark costs only the pay for those hours. Your stake is at risk if you lose data or cheat, and only with proof.</p>
          </section>
        </aside>
      </div>
    </>
  );
}

function StakeSheet({ close }: { close: () => void }) {
  const title = `Go ${FIRST.name}`;
  return (
    <Sheet label={title} title={title} close={close}
      text="With a stake, agents can choose your Mac. You can unstake later. It takes 14 days."
      actions={<><Btn label="Cancel" onClick={close} /><Btn label={`Sign and go ${FIRST.name}`} icon="key-round" kind="go" soon /></>}>
      <NotYet>Staking isn’t switched on yet. Nothing here can be signed or paid, and nothing is live.</NotYet>
      <p className="big" style={{ fontSize: 34, lineHeight: "42px", marginTop: 16 }}>{FIRST.stake}</p>
      <p className="soft">Set in dollars and paid in BUNKER. The amount in BUNKER isn’t known yet.</p>
    </Sheet>
  );
}

export function ProvidePage({ screen, go, view }: PageProps) {
  const close = useCallback(() => go("staking"), [go]);
  return (
    <Screen id={screen}>
      {screen === "provide" ? <PowerTab go={go} view={view} /> : <StakingTab go={go} />}
      {screen === "stake" && <StakeSheet close={close} />}
    </Screen>
  );
}
