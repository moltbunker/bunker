import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import type { WasmFleet } from "../wasm-bridge";
import { AgentTab } from "./agent-tabs";
import { TalkAnswer } from "./agent-talk";

const fleet = {
  agent: "a".repeat(64), release: "b".repeat(64), name: "shift", routes: ["shift", "other"],
  running: true, active: true,
} as WasmFleet;

test("Talk binds its one public send to a live agent, an exact release and a declared route", () => {
  const askAgent = vi.fn();
  const page = (fresh: boolean, agent: WasmFleet) => renderToStaticMarkup(
    <AgentTab screen="talk" fleet={agent} go={vi.fn()} fresh={fresh} clones={null} askAgent={askAgent} />);
  const html = page(true, fleet);
  expect(html).toContain("Hosts can read your message");
  expect(html).toContain('data-bunker-ask="send"');
  expect(html).toContain(`data-bunker-agent="${fleet.agent}"`);
  expect(html).toContain(`data-bunker-release="${fleet.release}"`);
  expect(html).toContain('data-bunker-route="shift"');
  expect(html).toContain('value="other"');
  expect(html).toContain("Enter a public message to send.");
  expect(html).not.toContain("data-bunker-private");
  expect(html).not.toContain("data-not-yet");
  for (const blocked of [page(false, fleet), page(true, { ...fleet, active: false }), page(true, { ...fleet, running: false })]) {
    expect(blocked).toMatch(/<textarea[^>]*disabled/);
    expect(blocked).toMatch(/<button[^>]*disabled[^>]*data-bunker-ask/);
  }
  expect(askAgent).not.toHaveBeenCalled();
});

test("a reply is inert text, including markup, and binary answers expose only a count", () => {
  const answer = { ok: true, agent: fleet.agent, release: fleet.release, route: "shift",
    slot: 2, provider: "c".repeat(64), bytes: 8 } as const;
  const html = renderToStaticMarkup(<TalkAnswer input="xyz" answer={{ ...answer, reply: "<script>" }} />);
  expect(html).not.toContain("<script>");
  expect(html).toContain("&lt;script&gt;");
  expect(html).toContain("Clone 2");
  expect(renderToStaticMarkup(<TalkAnswer input="xyz" answer={answer} />)).toContain("non-printable reply · 8 bytes");
});
