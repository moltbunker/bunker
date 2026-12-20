import { expect, test } from "vitest";
import { census, lanes, story } from "./agent-history";
import type { AgentEvent, WasmFleet } from "./wasm-bridge";

const A = "a".repeat(64);
const B = "b".repeat(64);
const e = (at: number, kind: AgentEvent["kind"], slot = 0, spare = false, agent = A): AgentEvent =>
  ({ at, kind, agent: kind.startsWith("daemon") ? "" : agent, name: kind.startsWith("daemon") ? "" : agent === A ? "prover" : "other", slot, spare });

test("a lane is drawn only between a checked answer and the last thing that ended it", () => {
  const events = [
    e(90, "daemon-started"), e(100, "deployed"),
    e(110, "clone-alive", 1), e(111, "clone-alive", 2), e(112, "clone-alive", 3),
    e(115, "clone-alive", 1, false, B),
    e(200, "clone-dark", 2), e(211, "clone-alive", 2, true),
    e(300, "stopped"), e(300, "clone-dark", 1, false, B),
    e(400, "started"), e(410, "clone-alive", 3),
    e(500, "daemon-lost"), e(900, "daemon-started"), e(910, "clone-alive", 1),
  ];
  expect(lanes(events, A)).toEqual([
    { slot: 1, spans: [{ from: 110, to: 300, ended: "rest", spare: false }, { from: 910, spare: false }] },
    { slot: 2, spans: [
      { from: 111, to: 200, ended: "dark", spare: false },
      { from: 211, to: 300, ended: "rest", spare: true, after: 11, grewFrom: 1 },
    ] },
    { slot: 3, spans: [{ from: 112, to: 300, ended: "rest", spare: false }, { from: 410, to: 500, ended: "rest", spare: false }] },
  ]);
  // Another agent's events never draw on this one.
  expect(lanes(events, B)[0]?.spans).toEqual([{ from: 115, to: 300, ended: "dark", spare: false }]);
  expect(lanes([], A).every((lane) => lane.spans.length === 0)).toBe(true);
});

test("the story tells a start once and an escape only after the new clone answered", () => {
  const told = story([
    e(90, "daemon-started"), e(100, "deployed"),
    e(110, "clone-alive", 1), e(111, "clone-alive", 2), e(112, "clone-alive", 3),
    e(200, "clone-dark", 2), e(211, "clone-alive", 2, true),
    e(220, "clone-dark", 3), e(400, "clone-alive", 3),
    e(500, "stopped"), e(600, "retired"), e(700, "daemon-stopped"),
  ]).map((item) => [item.at, item.kind, item.say, item.side, item.about]);
  expect(told).toEqual([
    [90, "daemon", "Your daemon started", "On", "This Mac"],
    [100, "you", "You deployed prover", "Signed", "Agents"],
    [112, "alive", "prover came alive", "3 of 3 answered", "Agents"],
    [200, "dark", "A clone of prover went dark", "2 of 3 answered", "Agents"],
    [211, "escaped", "prover escaped", "3 of 3 answered", "Agents"],
    [220, "dark", "A clone of prover went dark", "2 of 3 answered", "Agents"],
    [400, "escaped", "prover grew its clone back", "3 of 3 answered", "Agents"],
    [500, "you", "You stopped prover", "Stopped", "Agents"],
    [600, "ended", "You retired prover", "Retired", "Agents"],
    [700, "daemon", "Your daemon stopped", "Off", "This Mac"],
  ]);
  const escaped = story([e(100, "clone-alive", 1), e(200, "clone-dark", 1), e(211, "clone-alive", 1, true)]);
  expect(escaped[1]?.sub).toBe("It cloned itself again in 11 seconds");
  // A clone that went dark and never answered again is not an escape.
  expect(story([e(100, "clone-alive", 1), e(200, "clone-dark", 1)]).some((item) => item.kind === "escaped")).toBe(false);
  // A daemon that ended without a word says when it last ran, and no more.
  expect(story([e(100, "daemon-lost")])[0]?.kind).toBe("dark");
  expect(new Set(told.map((item) => item[0])).size).toBe(told.length);
});

test("the census counts only clones that answer in the list it was given", () => {
  const slot = (n: number, state: string) => ({ slot: n, provider: "", spare: "", state, replacement: false, restarts: 0, problem: "" });
  const fleet = (running: boolean, states: string[]) => ({ running, slots: states.map((s, i) => slot(i + 1, s)) }) as unknown as WasmFleet;
  expect(census([fleet(true, ["serving", "serving", "replacing"]), fleet(false, ["stopped", "stopped", "stopped"])]))
    .toEqual({ agents: 2, clones: 3, alive: 2 });
  expect(census([])).toEqual({ agents: 0, clones: 0, alive: 0 });
});
