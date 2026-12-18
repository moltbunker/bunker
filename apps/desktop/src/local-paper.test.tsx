import type { Connection, NodeStatus } from "@bunker/schemas";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test, vi } from "vitest";
import { type LocalPaperResult, validLocalPaperInput } from "./bridge";
import { LocalPaper, paperResult } from "./local-paper";

const ready: NodeStatus = {
  state: "ready",
  profile: "test",
  generation: "9007199254740993",
  capabilities: 15,
  activeJobs: 0,
  connectedPeers: 0,
  cursor: "1",
  localPaper: true,
};
const result = {
  ok: true,
  profile: ready.profile,
  generation: ready.generation,
  route: "search",
  reply: "p002\np003",
} as const satisfies LocalPaperResult;

test("only an authorized and ready node offers the search form", () => {
  const client = { queryLocalPaper: vi.fn(), onReadInvalidated: vi.fn() };
  const render = (connection: Connection) =>
    renderToStaticMarkup(<LocalPaper connection={connection} client={client} />);
  expect(render({ state: "unavailable" })).toBe("");
  expect(render({ state: "online", status: { ...ready, localPaper: undefined } })).toBe("");
  const paused = render({ state: "online", status: { ...ready, state: "draining" } });
  expect(paused).toContain("Search is paused");
  expect(paused).not.toContain("<form");
  const markup = render({ state: "online", status: ready });
  expect(markup).toContain('for="local-paper-query"');
  expect(markup).toContain('id="local-paper-search" disabled=""');
  expect(markup).toContain('role="status"');
  expect(client.queryLocalPaper).not.toHaveBeenCalled();
});

test("search submission is bounded in bytes and rejects control characters", () => {
  expect(validLocalPaperInput("search", "é".repeat(128))).toBe(true);
  for (const value of ["", "a".repeat(257), "é".repeat(129), "test\n", "a\0b", "\ud800"]) {
    expect(validLocalPaperInput("search", value)).toBe(false);
  }
});

test("only ordered document IDs from the current profile and generation can be selected", () => {
  expect(paperResult(ready, "search", result)).toEqual({ ids: ["p002", "p003"] });
  expect(paperResult(ready, "search", { ...result, reply: "" })).toEqual({ ids: [] });
  for (const reply of ["p001\np001", "p003\np002", "p003\n", "p01", "p002\n<a>", "p002\r"]) {
    expect(paperResult(ready, "search", { ...result, reply })).toEqual({ error: "incompatible" });
  }
  for (const change of [{ profile: "other" }, { generation: "9007199254740992" }]) {
    expect(paperResult(ready, "search", { ...result, ...change })).toEqual({ error: "stale" });
  }
  expect(paperResult(ready, "document", result)).toEqual({ error: "incompatible" });
});

test("documents accept bounded text and preserve only known errors", () => {
  const read = (reply: string) =>
    paperResult(ready, "document", { ...result, route: "document", reply });
  expect(read("Encrypted search")).toEqual({ title: "Encrypted search" });
  for (const title of ["", "title\nmore", "\u202eabc", "é".repeat(32769)]) {
    expect(read(title)).toEqual({ error: "incompatible" });
  }
  const bad = { ok: false, error: "untrusted diagnostic" } as unknown as LocalPaperResult;
  expect(paperResult(ready, "document", bad)).toEqual({ error: "incompatible" });
  expect(paperResult(ready, "document", { ok: false, error: "missing" })).toEqual({
    error: "missing",
  });
});
