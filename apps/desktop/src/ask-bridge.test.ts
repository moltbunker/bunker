import { expect, test } from "vitest";
import { askReply, maxAskBytes, validAsk } from "./ask-bridge";

const q = { agent: "a".repeat(64), release: "b".repeat(64), route: "shift", input: "xyz" };

test("public messages are exact, printable, bounded in bytes and separate from credentials", () => {
  expect(validAsk(q)).toBe(true);
  expect(validAsk({ ...q, input: "🧪".repeat(maxAskBytes / 4) })).toBe(true);
  for (const change of [
    { owner: q.agent }, { secret: "value" }, { file: "path" }, { agent: "0".repeat(64) }, { release: "abc" },
    { route: "../shift" }, { route: "A" }, { route: "a".repeat(64) }, { input: "x".repeat(maxAskBytes + 1) },
    { input: "🧪".repeat(maxAskBytes / 4 + 1) }, { input: "\u202E" }, { input: "\uD800" }, { input: "a\0b" },
  ]) expect(validAsk({ ...q, ...change })).toBe(false);
});

test("only typed answers and fixed failure codes cross into the page", () => {
  const good = { ok: true, agent: q.agent, release: q.release, route: q.route, provider: "c".repeat(64),
    slot: 2, reply: "✓", bytes: 3 };
  expect(askReply(good)).toEqual(good);
  const failed = { ok: false, error: "failed" };
  for (const change of [
    { reply: "a\0b" }, { debug: "message" }, { provider: "" }, { slot: 0 }, { slot: 4 }, { bytes: 1 }, { bytes: maxAskBytes + 1 },
  ]) expect(askReply({ ...good, ...change })).toEqual(failed);
  expect(askReply({ ok: false, error: "internal detail" })).toEqual(failed);
  expect(askReply({ ok: false, error: "denied", detail: "internal detail" })).toEqual({ ok: false, error: "denied" });
});
