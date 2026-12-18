import type { Connection } from "@bunker/schemas";
import { expect, test } from "vitest";
import { readStatus, selectedProfile } from "./access";
import { entryURL, origin } from "./assets";

const frame = { url: entryURL, origin, detached: false };
const sender = { mainFrame: frame, isDestroyed: () => false };
const call = { senderFrame: frame, sender };
const current = {
  state: "online",
  status: {
    profile: "lab",
    generation: "9007199254740993",
    cursor: "1",
    activeJobs: 0,
    connectedPeers: 2,
    state: "ready",
    capabilities: 15,
  },
} as const;

test("authorizes only the live main frame of the selected window", () => {
  const snapshot = readStatus(call, [], sender, current);
  expect(snapshot).toEqual(current);
  expect(snapshot).not.toBe(current);
  expect(() => readStatus(call, [], undefined, current)).toThrow();
  expect(() => readStatus(call, [], { ...sender }, current)).toThrow();
  expect(() => readStatus({ sender, senderFrame: null }, [], sender, current)).toThrow();
  expect(() => readStatus({ sender, senderFrame: { ...frame } }, [], sender, current)).toThrow();
  const destroyed = { ...sender, isDestroyed: () => true };
  expect(() => readStatus({ ...call, sender: destroyed }, [], destroyed, current)).toThrow();
});

test.each([
  { detached: true },
  { origin: "bunker-app://other" },
  { origin: "null" },
  { origin: "https://desktop" },
  { url: `${entryURL}#changed` },
  { url: `${entryURL}?location=elsewhere` },
  { url: "file:///index.html" },
])("rejects a stale or unexpected frame %j", (change) => {
  const altered = { ...frame, ...change };
  const expected = { ...sender, mainFrame: altered };
  expect(() =>
    readStatus({ sender: expected, senderFrame: altered }, [], expected, current),
  ).toThrow();
});

test("rejects extra arguments, private fields and elevated role masks in main", () => {
  for (const arg of [null, undefined, {}, "/path", 1, [], false]) {
    expect(() => readStatus(call, [arg], sender, current)).toThrow();
  }
  for (const change of [{ key: "sensitive" }, { capabilities: 511 }, { generation: 1n }]) {
    const invalid = { ...current, status: { ...current.status, ...change } } as Connection;
    expect(() => readStatus(call, [], sender, invalid)).toThrow("Status unavailable");
  }
});

test("requires a single explicit absolute launch path", () => {
  expect(selectedProfile(["--profile=/tmp/test"])).toBe("/tmp/test");
  expect(selectedProfile(["app", "--profile", "/tmp/with spaces"])).toBe("/tmp/with spaces");
  for (const invalid of [
    [],
    ["--profile"],
    ["--profile="],
    ["--profile=relative"],
    ["--profile=/tmp/a", "--profile", "/tmp/b"],
    ["--profile", "/tmp/../other"],
    ["--profile", "/tmp/a\0b"],
  ])
    expect(selectedProfile(invalid)).toBeUndefined();
});
