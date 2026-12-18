import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import { type Daemon, Home, type Watch } from "./home";
import type { AgentEvent } from "./wasm-bridge";

const A = "a".repeat(64);
const event = (at: number, kind: AgentEvent["kind"], slot = 0): AgentEvent =>
  ({ at, kind, agent: kind.startsWith("daemon") ? "" : A, name: kind.startsWith("daemon") ? "" : "prover", slot, spare: false });
const events = [event(90, "daemon-started"), event(100, "deployed"),
  event(110, "clone-alive", 1), event(111, "clone-alive", 2), event(112, "clone-alive", 3)];
const home = (daemon: Daemon, watch: Partial<Watch> = {}, canStart = true) => renderToStaticMarkup(
  <Home daemon={daemon} watch={{ events, checked: 120, fresh: true, ...watch }} lastAlive={120} canStart={canStart}
    startNode={async () => true} deploy={() => {}} open={() => {}} settings={() => {}} />);

test("a fresh list puts the newest event on the stage and the rest below", () => {
  const html = home("live");
  expect(html).toContain("Encrypted messaging channel");
  expect(html).toContain('aria-label="prover came alive"');
  expect(html.indexOf("You deployed prover")).toBeLessThan(html.indexOf("Your daemon started"));
  expect(html.match(/class="primary"/g)).toHaveLength(1);
});

test("an old list says when it was checked and no longer claims to be live", () => {
  const html = home("live", { fresh: false });
  expect(html).not.toContain("Encrypted messaging channel");
  expect(html).toMatch(/Last checked at \d\d:\d\d/);
});

test.each<[Daemon, string]>([
  ["off", "Your daemon is off"],
  ["starting", "Waking your daemon"],
  ["paused", "Paused while this Mac is locked"],
  ["silent", "Your daemon isn’t answering"],
])("while the daemon is %s the story gives way and nothing says alive", (daemon, title) => {
  const html = home(daemon);
  expect(html).toContain(title);
  expect(html).not.toMatch(/came alive|Live from|is alive/);
  expect(html.includes("last seen alive at")).toBe(daemon === "off" || daemon === "silent");
  expect(html.includes('data-bunker-node="start"')).toBe(daemon === "off");
});

test("a profile the app can’t start gets the terminal command and no button", () => {
  const html = home("off", {}, false);
  expect(html).not.toContain("data-bunker-node");
  expect(html).toContain("bunker daemon start");
});
