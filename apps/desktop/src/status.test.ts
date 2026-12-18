import { readFileSync } from "node:fs";
import { create, fromBinary, toBinary, toJson } from "@bufbuild/protobuf";
import { expect, test } from "vitest";
import { ActivitySchema, StatusSchema, Status_State } from "./generated/bunker/control/v1/control_pb";
import { controlLimit, decodeActivity, decodeStatus } from "./status";

const fixture = new URL("../../../tests/fixtures/control-status.hex", import.meta.url);
const bytes = Buffer.from(readFileSync(fixture, "utf8").trim(), "hex");
const message = fromBinary(StatusSchema, bytes);
test("matches the cross-language v1 fixture exactly", () => {
  expect(message.generation).toBe(9007199254740993n);
  expect(message.state).toBe(Status_State.READY);
  expect(Buffer.from(toBinary(StatusSchema, message))).toEqual(bytes);
  const json = new URL("control-status.json", fixture);
  expect(toJson(StatusSchema, message)).toEqual(JSON.parse(readFileSync(json, "utf8")));
  const projection = decodeStatus(bytes, "lab");
  expect(Object.hasOwn(projection, "reservedSlots")).toBe(false);
  expect(JSON.parse(JSON.stringify(projection))).toEqual({
    profile: "lab",
    generation: "9007199254740993",
    cursor: "9",
    state: "ready",
    activeJobs: 1,
    connectedPeers: 2,
    capabilities: 15,
  });
});

test("accepts the largest legal v1 snapshot", () => {
  const max = {
    ...message,
    profile: "X".repeat(64),
    generation: 2n ** 64n - 1n,
    cursor: 2n ** 64n - 1n,
    activeJobs: 2 ** 32 - 1,
    connectedPeers: 2 ** 32 - 1,
    capabilities: 511,
  };
  const full = toBinary(StatusSchema, max);
  expect(decodeStatus(full, max.profile).generation).toBe("18446744073709551615");
  const activity = toBinary(ActivitySchema, create(ActivitySchema, { status: max, reservedSlots: 256 }));
  expect(decodeActivity(activity, max.profile)).toMatchObject({
    activeJobs: 0xffffffff - 256,
    reservedSlots: 256,
  });
});

function activity(total: number, reservedSlots: number) {
  const status = create(StatusSchema, { ...message, activeJobs: total });
  return toBinary(ActivitySchema, create(ActivitySchema, { status, reservedSlots }));
}

test("activity separates lease slots from occupied jobs and preserves measured zero", () => {
  for (const [total, held] of [[0, 0], [1, 0], [2, 2], [3, 2], [4, 2]] as const) {
    expect(decodeActivity(activity(total, held), "lab")).toEqual({
      ...decodeStatus(bytes, "lab"),
      activeJobs: total - held,
      reservedSlots: held,
    });
  }
});

test("activity requires canonical closed schemas at both levels and consistent counts", () => {
  const measured = activity(3, 2);
  const nested = (...extra: number[]) =>
    Uint8Array.of(10, bytes.length + extra.length, ...bytes, ...extra);
  expect(() => decodeActivity(measured, "other")).toThrow();
  expect(() => decodeStatus(measured, "lab")).toThrow();
  for (const invalid of [
    bytes,
    new Uint8Array(),
    new Uint8Array(113),
    Uint8Array.of(16, 1),
    activity(1, 2),
    activity(258, 257),
    nested(72, 1),
    nested(8, 1),
    Uint8Array.of(...measured, 32, 1),
    Uint8Array.of(...measured, 24, 1, 24, 1),
    Uint8Array.of(...measured, 24, 0),
    Uint8Array.of(...measured, 16, 1),
    Uint8Array.of(...nested(), 16, 0),
    Uint8Array.of(...nested(), 16, 0x81, 0),
    Uint8Array.of(...nested(), ...nested()),
    Uint8Array.of(...nested(), 16, 0x80, 0x80, 0x80, 0x80, 0x10),
  ]) {
    expect(() => decodeActivity(invalid, "lab")).toThrow();
  }
});

test("only a ready desktop activity can opt into local paper", () => {
  const local = (capabilities: number, state = Status_State.READY) =>
    decodeActivity(toBinary(ActivitySchema, create(ActivitySchema, {
      status: create(StatusSchema, { ...message, capabilities, state }), localPaper: true,
    })), "lab");
  expect(local(15).localPaper).toBe(true);
  expect(() => local(511)).toThrow();
  expect(() => local(15, Status_State.DRAINING)).toThrow();
});

test("requires a supported state, protocol and profile", () => {
  expect(() => decodeStatus(bytes, "other")).toThrow();
  for (const patch of [
    { major: 2 },
    { state: 0 },
    { state: 45 },
    { generation: 0n },
    { capabilities: 0 },
    { capabilities: 512 },
    { profile: ".." },
  ]) {
    const changed = create(StatusSchema, { ...message, ...patch });
    expect(() => decodeStatus(toBinary(StatusSchema, changed), changed.profile)).toThrow();
  }
});

test("rejects malformed, oversized, duplicate and unknown fields", () => {
  for (const invalid of [
    new Uint8Array(),
    new Uint8Array(controlLimit + 1),
    bytes.subarray(0, -1),
    Uint8Array.of(...bytes, 0x48, 0x01),
    Uint8Array.of(...bytes, 0x08, 0x01),
    Uint8Array.of(0x08, 0x81, 0, ...bytes.subarray(2)),
    Uint8Array.of(...bytes.subarray(2), 0x08, 0x01),
    Uint8Array.of(...bytes.subarray(0, -1), 0x80, 0x80, 0x80, 0x80, 0x10),
  ]) {
    expect(() => decodeStatus(invalid, "lab")).toThrow();
  }
});
