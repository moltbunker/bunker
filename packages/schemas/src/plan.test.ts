import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { parsePlanDraft, serializePlanDraft } from "./plan";

const fixture = readFileSync(new URL("../../../tests/fixtures/plan.json", import.meta.url), "utf8");

test("paper index round-trips exactly, including arrays, order and explicit zero", () => {
  const draft = parsePlanDraft(fixture);
  expect(draft.service.capabilities).toStrictEqual([]);
  expect(draft.placement.max_spend_microunits).toBe("0");
  expect(draft.service.limits.state_bytes).toBe("0");
  expect(draft.service.limits.effects_per_event).toBe("0");
  expect(draft.service.limits.wall_ms).toBe("1000");
  expect(draft.placement.duration_seconds).toBe("28800");
  expect(serializePlanDraft(draft)).toBe(JSON.stringify(JSON.parse(fixture)));
});

test("absence is preserved without manufacturing a ceiling", () => {
  const { max_spend_microunits, ...placement } = parsePlanDraft(fixture).placement;
  expect(max_spend_microunits).toBe("0");
  const encoded = serializePlanDraft({ ...parsePlanDraft(fixture), placement });
  expect(parsePlanDraft(encoded).placement).not.toHaveProperty("max_spend_microunits");
});

test.each(["🌱", "\\uD83C\\uDF31"])("preserves supplementary-plane source %s", (source) => {
  const json = fixture.replace("./paper-index", `./${source}`);
  const draft = parsePlanDraft(json);
  expect(draft.build.source).toBe("./🌱");
  expect(parsePlanDraft(serializePlanDraft(draft))).toStrictEqual(draft);
});

test.each(["\uFFFD", "\\uFFFD", "\\uD83C", "\\uDF31"])(
  "rejects lossy Unicode source %s",
  (source) => {
    const json = fixture.replace("./paper-index", `./${source}`);
    expect(() => parsePlanDraft(json)).toThrow("Invalid plan draft");
    expect(() => serializePlanDraft(JSON.parse(json))).toThrow("Invalid plan draft");
  },
);

test.each(["9007199254740993", "18446744073709551615"])("preserves fuel %s exactly", (value) => {
  const draft = parsePlanDraft(fixture);
  draft.service.limits.fuel_per_event = value;
  const encoded = serializePlanDraft(draft);
  expect(parsePlanDraft(encoded).service.limits.fuel_per_event).toBe(value);
});

test.each([
  0,
  0.1,
  null,
  false,
  "4294967296",
  "99999999999",
  "001",
  "0.5",
  "+5",
  "-1",
  "3e3",
  "1\n",
  "",
])("rejects ambiguous uint32 input %j", (value) => {
  const input = JSON.parse(fixture);
  input.service.limits.wall_ms = value;
  expect(() => parsePlanDraft(JSON.stringify(input))).toThrow();
  expect(() => serializePlanDraft(input)).toThrow();
});

test.each([
  ["api", "moltbunker/v2"],
  ["build.source", "./../outside"],
  ["build.source", "/absolute"],
  ["build.source", "./bad\\path"],
  ["build.source", "./bad\0path"],
  ["build.source", "./bad\u202epath"],
  ["build.source", "./bad\npath"],
  ["build.source", "./bad\tpath"],
  ["build.source", "./bad\uD800path"],
  ["build.source", `./${"é".repeat(128)}`],
  ["build.required_checks", []],
  ["service.elevated", "yes"],
  ["service.limits.state_bytes", "1"],
  ["service.limits.effects_per_event", "1"],
  ["service.limits.fuel_per_event", "18446744073709551616"],
  ["service.limits.wasm_memory_bytes", 10000000],
  ["service.capabilities", ["sign"]],
  ["network.public_routes", ["search", "search"]],
  ["network.public_routes", Array.from({ length: 65 }, (_, i) => `x${i}`)],
  ["network.protocol", "/unrelated"],
  ["placement.max_spend_microunits", null],
  ["placement.max_spend_microunits", "1"],
  ["offline.privileged_changes", "allow"],
  ["author.requestable_effects", ["build", "build"]],
  ["author.publish_target", "another/target"],
])("rejects malformed or unsupported %s", (path, value) => {
  const input = JSON.parse(fixture);
  const fields = String(path).split(".");
  const field = fields.pop();
  if (!field) throw new Error("Missing test field");
  const parent = fields.reduce((object, key) => object[key], input);
  parent[field] = value;
  expect(() => parsePlanDraft(JSON.stringify(input))).toThrow();
  expect(() => serializePlanDraft(input)).toThrow();
});

test("rejects omitted required fields", () => {
  const input = JSON.parse(fixture);
  input.service.limits.state_bytes = undefined;
  expect(() => parsePlanDraft(JSON.stringify(input))).toThrow();
});

test("rejects duplicate keys at any level, including escaped spellings", () => {
  for (const json of [
    fixture.replace('"name":', '"name":"another","name":'),
    fixture.replace('"wall_ms":', '"wall\\u005fms":"0","wall_ms":'),
  ]) {
    expect(() => parsePlanDraft(json)).toThrow("Duplicate plan field");
  }
  const input = parsePlanDraft(fixture);
  input.build.source = './quoted"file';
  expect(parsePlanDraft(serializePlanDraft(input))).toStrictEqual(input);
});

test("refuses oversized or malformed JSON without echoing user data", () => {
  expect(() => parsePlanDraft(" ".repeat(128 * 1024) + fixture)).toThrow("Invalid plan size");
  expect(() => parsePlanDraft("malformed fixture")).toThrow(/^Invalid plan JSON$/);
  expect(() => parsePlanDraft(fixture + fixture)).toThrow(/^Invalid plan JSON$/);
});
