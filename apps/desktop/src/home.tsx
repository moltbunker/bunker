import { ChevronRight, GitFork, HeartPulse, Moon, PenLine, Power, Rocket, Skull } from "@bunker/ui/icons";
import head from "../../../docs/brand/moltbot.svg?no-inline";
import { useEffect, useMemo, useState } from "react";
import { type StoryItem, type StoryKind, clock, story } from "./agent-history";
import type { AgentEvent } from "./wasm-bridge";
import "./home.css";

// What the daemon is doing, as far as this window can tell.
export type Daemon = "live" | "starting" | "paused" | "off" | "silent";

export type Watch = {
  events: AgentEvent[];
  // When the daemon last answered with a list, in Unix seconds. Zero before
  // the first one.
  checked: number;
  // False while the newest list is old or the last one failed.
  fresh: boolean;
};

const icons: Record<StoryKind, typeof Skull> = {
  alive: HeartPulse, dark: Skull, escaped: GitFork, you: PenLine, ended: Moon, daemon: Power,
};
const filters = ["Everything", "Agents", "BUNKER", "This Mac"] as const;

const wide = "ABCDEFHKNPRSTXZ0234579#%&";
const thin = "1iltfj!/:;";
// A stand-in of about the same width, so the line never jitters.
function cipher(char: string) {
  if (char === " ") return char;
  const set = thin.includes(char) || char === "I" || char === "." || char === "," || char === "’" ? thin : wide;
  return set[Math.floor(Math.random() * set.length)] ?? char;
}

// Scrambled letters settle into words, left to right, in 0.8 seconds.
function Headline({ text }: { text: string }) {
  const [settled, setSettled] = useState(text.length);
  const [, setTick] = useState(0);
  useEffect(() => {
    if (typeof matchMedia !== "function" || matchMedia("(prefers-reduced-motion: reduce)").matches) {
      setSettled(text.length);
      return;
    }
    const start = performance.now();
    setSettled(0);
    const timer = window.setInterval(() => {
      const done = Math.min(1, (performance.now() - start) / 800);
      setSettled(Math.round(done * text.length));
      setTick((tick) => tick + 1);
      if (done === 1) window.clearInterval(timer);
    }, 45);
    return () => window.clearInterval(timer);
  }, [text]);
  return (
    <span aria-hidden="true">
      {[...text].map((char, index) => index < settled
        ? char
        : <i key={index} className="raw" data-c={cipher(char)}>{char}</i>)}
    </span>
  );
}

function day(at: number, now: number) {
  const date = new Date(at * 1000);
  const today = new Date(now);
  const days = Math.round((new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime() -
    new Date(date.getFullYear(), date.getMonth(), date.getDate()).getTime()) / 86_400_000);
  if (days <= 0) return "Today";
  if (days === 1) return "Yesterday";
  return date.toLocaleDateString([], { day: "numeric", month: "long" });
}

function Still({ title, text, children }: { title: string; text: string; children?: React.ReactNode }) {
  return (
    <section className="still" aria-labelledby="home-title">
      <div>
        <img src={head} alt="" draggable={false} width="136" />
        <h1 id="home-title">{title}</h1>
        <p>{text}</p>
        {children}
      </div>
    </section>
  );
}

export function Home({
  daemon,
  watch,
  lastAlive,
  canStart,
  startNode,
  deploy,
  open,
  settings,
}: {
  daemon: Daemon;
  watch: Watch;
  // When a clone was last seen alive, if the app has seen one.
  lastAlive: number;
  canStart: boolean;
  startNode?: (() => Promise<boolean>) | undefined;
  deploy?: (() => void) | undefined;
  open: (item: StoryItem) => void;
  settings: () => void;
}) {
  const [only, setOnly] = useState<(typeof filters)[number]>("Everything");
  const [now, setNow] = useState(Date.now);
  const [asked, setAsked] = useState(false);
  const items = useMemo(() => story(watch.events).reverse(), [watch.events]);
  useEffect(() => setNow(Date.now()), [items]);
  useEffect(() => {
    if (daemon !== "off") setAsked(false);
  }, [daemon]);

  if (daemon === "off") {
    const seen = lastAlive ? ` Your agents were last seen alive at ${clock(lastAlive)}.` : "";
    return (
      <Still title="Your daemon is off" text={`This Mac hosts nothing right now.${seen}`}>
        {canStart && startNode ? (
          <button type="button" id="daemon-start" className="primary big" data-bunker-node="start"
            disabled={asked} onClick={() => { setAsked(true); void startNode().finally(() => setAsked(false)); }}>
            <Power aria-hidden="true" />
            Start daemon
          </button>
        ) : (
          <p className="still-note">Start it from a terminal with <code>bunker daemon start</code>.</p>
        )}
      </Still>
    );
  }
  if (daemon === "starting") {
    return <Still title="Waking your daemon" text="Nothing is confirmed yet. This takes a few seconds." />;
  }
  if (daemon === "paused") {
    return <Still title="Paused while this Mac is locked" text="Bunker checks on your agents again when you’re back." />;
  }
  if (daemon === "silent") {
    return (
      <Still title="Your daemon isn’t answering"
        text={`This window can’t confirm anything right now.${lastAlive ? ` Your agents were last seen alive at ${clock(lastAlive)}.` : ""}`}>
        <button type="button" onClick={settings}>Open Settings</button>
      </Still>
    );
  }

  const [top, ...rest] = items;
  const Top = top ? icons[top.kind] : Rocket;
  const groups: { name: string; rows: StoryItem[] }[] = [];
  for (const item of rest) {
    if (only !== "Everything" && item.about !== only) continue;
    const name = day(item.at, now);
    const last = groups[groups.length - 1];
    if (last?.name === name) last.rows.push(item);
    else groups.push({ name, rows: [item] });
  }
  return (
    <div className="home" data-fresh={watch.fresh}>
      <section className="sky now" aria-labelledby="home-title">
        <header className="feedhead">
          <h1 id="home-title">
            <i className="pulse" data-on={watch.fresh} aria-hidden="true" />
            {watch.fresh ? "Encrypted messaging channel" : watch.checked ? `Last checked at ${clock(watch.checked)}` : "Checking your daemon"}
          </h1>
          {deploy && (
            <button type="button" id="home-deploy" className="primary" onClick={deploy}>
              <Rocket aria-hidden="true" />
              Deploy agent
            </button>
          )}
        </header>
        <div className="stage" aria-live="polite">
          {top ? (
            <div className="event" data-kind={top.kind} key={top.key}>
              <span className="disc"><Top aria-hidden="true" /></span>
              <div>
                <button type="button" className="say" aria-label={top.say} onClick={() => open(top)}>
                  <Headline text={top.say} />
                </button>
                <p>{top.sub}</p>
              </div>
              <time dateTime={new Date(top.at * 1000).toISOString()}>{clock(top.at)}</time>
            </div>
          ) : (
            <div className="event">
              <span className="disc"><Rocket aria-hidden="true" /></span>
              <div>
                <span className="say">{watch.checked ? "Nothing has happened yet" : "Reading the story"}</span>
                <p>{watch.checked ? "Deploy an agent and its story starts here." : "Waiting for the daemon’s first answer."}</p>
              </div>
            </div>
          )}
        </div>
      </section>
      <section className="feed" aria-label="Earlier">
        <header>
          <h2>{groups[0]?.name ?? "Today"}</h2>
          <div className="seg" role="group" aria-label="Show">
            {filters.map((name) => (
              <button type="button" key={name} aria-pressed={only === name} onClick={() => setOnly(name)}>{name}</button>
            ))}
          </div>
        </header>
        {groups.length === 0 && (
          <p className="feed-empty">
            {only === "BUNKER" ? "No BUNKER has moved yet." : rest.length ? "Nothing of this kind yet." : "Earlier events appear here as they happen."}
          </p>
        )}
        {groups.map((group, index) => (
          <div key={group.name}>
            {index > 0 && <h2 className="day">{group.name}</h2>}
            <ol className="events">
              {group.rows.map((item) => {
                const Icon = icons[item.kind];
                return (
                  <li key={item.key} data-kind={item.kind}>
                    <button type="button" onClick={() => open(item)}>
                      <span className="disc"><Icon aria-hidden="true" /></span>
                      <span className="what"><b>{item.say}</b><span>{item.sub}</span></span>
                      <span className="gist">{item.side}</span>
                      <time dateTime={new Date(item.at * 1000).toISOString()}>{clock(item.at)}</time>
                      <ChevronRight aria-hidden="true" />
                    </button>
                  </li>
                );
              })}
            </ol>
          </div>
        ))}
      </section>
    </div>
  );
}
