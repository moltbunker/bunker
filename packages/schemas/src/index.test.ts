import { expect, test } from "vitest";
import { nodeStatus, profileName, requestId, uint64Text } from "./index";

test.each(["0", "1000", "28800", "9007199254740993", "18446744073709551615"])(
  "preserves %s as decimal text",
  (value) => {
    const serialized = JSON.stringify(uint64Text.parse(value));
    expect(BigInt(uint64Text.parse(JSON.parse(serialized)))).toBe(BigInt(value));
  },
);
test.each([
  0,
  9.25,
  1n,
  "",
  "00",
  " 1",
  "1\n",
  "-1",
  "4.5",
  "+3",
  "1e9",
  "18446744073709551616",
  "1".repeat(21),
])("rejects malformed or oversized counters %s", (value) => {
  expect(uint64Text.safeParse(value).success).toBe(false);
});
test("rejects ambiguous local identifiers", () => {
  for (const invalid of ["", "../test", "a?", " bad", "x/y", "x\n", "☃", "_x", "-x", "x\0"]) {
    expect(profileName.safeParse(invalid).success).toBe(false);
    expect(requestId.safeParse(invalid).success).toBe(false);
  }
  expect(profileName.safeParse(`A._-${"0".repeat(60)}`).success).toBe(true);
  expect(profileName.safeParse("x".repeat(65)).success).toBe(false);
  expect(requestId.safeParse("x".repeat(128)).success).toBe(true);
  expect(requestId.safeParse("x".repeat(129)).success).toBe(false);
});
test("rejects privileged fields and counters outside the IPC contract", () => {
  const status = {
    profile: "lab",
    generation: "1",
    cursor: "0",
    state: "ready",
    activeJobs: 0,
    connectedPeers: 0,
    capabilities: 15,
  };
  expect(nodeStatus.parse(status)).toEqual(status);
  expect(nodeStatus.parse({ ...status, reservedSlots: 0 }).reservedSlots).toBe(0);
  expect(nodeStatus.parse({ ...status, reservedSlots: 256 }).reservedSlots).toBe(256);
  for (const patch of [
    { auth: true },
    { generation: "0" },
    { activeJobs: -1 },
    { reservedSlots: -1 },
    { reservedSlots: 257 },
    { reservedSlots: 1.5 },
    { reservedSlots: null },
    { activeJobs: 0xffffffff, reservedSlots: 1 },
    { connectedPeers: 2 ** 32 },
    { capabilities: 0 },
    { capabilities: 512 },
    { state: "unknown" },
  ]) {
    expect(nodeStatus.safeParse({ ...status, ...patch }).success).toBe(false);
  }
});
