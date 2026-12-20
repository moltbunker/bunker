import type { AgentEvent, WasmFleet } from "./wasm-bridge";

// Everything here is read from the daemon's history. It says what was seen,
// never what is true now: only a fresh agent list can say that a clone is
// alive.

// One stretch in which a clone answered its checks.
export type Span = {
  from: number;
  // Missing while the history has no end for it.
  to?: number;
  // "dark": it stopped answering. "rest": its agent or the daemon stopped.
  ended?: "dark" | "rest";
  spare: boolean;
  // Seconds between the clone before it going dark and this one answering.
  after?: number;
  // The clone it grew out of: one that was answering when this one started.
  grewFrom?: number;
};
export type Lane = { slot: number; spans: Span[] };

export function lanes(events: readonly AgentEvent[], agent: string): Lane[] {
  const out: Lane[] = [1, 2, 3].map((slot) => ({ slot, spans: [] }));
  const open = (lane: Lane) => {
    const last = lane.spans[lane.spans.length - 1];
    return last && last.to === undefined ? last : undefined;
  };
  const rest = (at: number) => {
    for (const lane of out) {
      const span = open(lane);
      if (span) Object.assign(span, { to: at, ended: "rest" });
    }
  };
  for (const event of events) {
    if (event.agent === "") {
      if (event.kind === "daemon-stopped" || event.kind === "daemon-lost") rest(event.at);
      continue;
    }
    if (event.agent !== agent) continue;
    const lane = out[event.slot - 1];
    if (!lane) {
      if (event.kind === "stopped" || event.kind === "retired" || event.kind === "expired") rest(event.at);
      continue;
    }
    const span = open(lane);
    if (event.kind === "clone-dark") {
      if (span) Object.assign(span, { to: event.at, ended: "dark" });
    } else if (event.kind === "clone-alive" && !span) {
      const before = lane.spans[lane.spans.length - 1];
      const next: Span = { from: event.at, spare: event.spare };
      if (before?.ended === "dark" && before.to !== undefined) {
        next.after = event.at - before.to;
        const survivor = out.find((other) => other !== lane && open(other));
        if (survivor) next.grewFrom = survivor.slot;
      }
      lane.spans.push(next);
    }
  }
  return out;
}

export type StoryKind = "alive" | "dark" | "escaped" | "you" | "ended" | "daemon";
// One line of the story on Home. The words are built here, so that every
// screen says the same thing about the same event.
export type StoryItem = {
  key: string;
  at: number;
  kind: StoryKind;
  about: "Agents" | "This Mac";
  say: string;
  sub: string;
  side: string;
  agent?: string;
};

function seconds(n: number) {
  if (n < 90) return `${n} ${n === 1 ? "second" : "seconds"}`;
  const minutes = Math.round(n / 60);
  if (minutes < 90) return `${minutes} minutes`;
  return `${Math.round(minutes / 60)} hours`;
}

export function clock(at: number) {
  return new Date(at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

// The story, oldest first. A start is told once, when the third clone has
// answered, and not once for each clone.
export function story(events: readonly AgentEvent[]): StoryItem[] {
  const out: StoryItem[] = [];
  // Per agent: which clones answer, when each went dark, and whether the
  // agent is still coming up after a start.
  const agents = new Map<string, { up: Set<number>; dark: Map<number, number>; rising: boolean }>();
  const of = (id: string) => {
    let state = agents.get(id);
    if (!state) {
      state = { up: new Set(), dark: new Map(), rising: true };
      agents.set(id, state);
    }
    return state;
  };
  events.forEach((event, index) => {
    const add = (item: Omit<StoryItem, "key" | "at" | "about" | "agent">) => out.push({
      ...item, key: `${event.at}-${index}`, at: event.at,
      about: event.agent ? "Agents" : "This Mac", ...(event.agent ? { agent: event.agent } : {}),
    });
    const { name } = event;
    switch (event.kind) {
      case "daemon-started":
        add({ kind: "daemon", say: "Your daemon started", sub: "Agents you left running come back", side: "On" });
        return;
      case "daemon-stopped":
      case "daemon-lost":
        for (const state of agents.values()) Object.assign(state, { up: new Set(), dark: new Map(), rising: true });
        add(event.kind === "daemon-stopped"
          ? { kind: "daemon", say: "Your daemon stopped", sub: "The agents on this Mac rest until it starts again", side: "Off" }
          : { kind: "dark", say: "Your daemon ended without a word", sub: `It last ran at ${clock(event.at)}. Its clones stopped with it`, side: "Off" });
        return;
      case "deployed":
        add({ kind: "you", say: `You deployed ${name}`, sub: "Three clones start on this Mac", side: "Signed" });
        return;
      case "started":
        Object.assign(of(event.agent), { up: new Set(), dark: new Map(), rising: true });
        add({ kind: "you", say: `You started ${name}`, sub: "Its three clones come back", side: "Starting" });
        return;
      case "stopped":
        Object.assign(of(event.agent), { up: new Set(), dark: new Map(), rising: true });
        add({ kind: "you", say: `You stopped ${name}`, sub: "Its clones rest until you start it again", side: "Stopped" });
        return;
      case "retired":
        agents.delete(event.agent);
        add({ kind: "ended", say: `You retired ${name}`, sub: "Its clones and its folder on this Mac are gone", side: "Retired" });
        return;
      case "expired":
        Object.assign(of(event.agent), { up: new Set(), dark: new Map(), rising: true });
        add({ kind: "ended", say: `${name} ran out of runtime`, sub: "Deploy it again to bring it back", side: "Ended" });
        return;
      case "clone-dark": {
        const state = of(event.agent);
        state.up.delete(event.slot);
        state.dark.set(event.slot, event.at);
        add({ kind: "dark", say: `A clone of ${name} went dark`, sub: `Clone ${event.slot} stopped answering on this Mac`, side: `${state.up.size} of 3 answered` });
        return;
      }
      case "clone-alive": {
        const state = of(event.agent);
        state.up.add(event.slot);
        const since = state.dark.get(event.slot);
        state.dark.delete(event.slot);
        if (since !== undefined) {
          add(event.spare
            ? { kind: "escaped", say: `${name} escaped`, sub: `It cloned itself again in ${seconds(event.at - since)}`, side: `${state.up.size} of 3 answered` }
            : { kind: "escaped", say: `${name} grew its clone back`, sub: `Clone ${event.slot} answered again after ${seconds(event.at - since)}`, side: `${state.up.size} of 3 answered` });
        } else if (state.rising && state.up.size === 3) {
          state.rising = false;
          add({ kind: "alive", say: `${name} came alive`, sub: "All three clones answered their check", side: "3 of 3 answered" });
        }
        return;
      }
    }
  });
  return out;
}

// What a fresh list says about all agents together, for the sidebar foot.
export function census(fleets: readonly WasmFleet[]) {
  let clones = 0;
  let alive = 0;
  for (const fleet of fleets) {
    if (!fleet.running) continue;
    clones += 3;
    alive += fleet.slots.filter((slot) => slot.state === "serving").length;
  }
  return { agents: fleets.length, clones, alive };
}
