import { expect, test } from "vitest";
import { Frames } from "./grpc";
import { launchMethod } from "./launch";

test("incrementally decodes split and coalesced gRPC messages", () => {
  const wire = Buffer.from([0, 0, 0, 0, 1, 0x11, 0, 0, 0, 0, 2, 0x22, 0x33]);
  for (let i = 0; i <= wire.length; i++) {
    const frames = new Frames();
    const messages = [...frames.read(wire.subarray(0, i)), ...frames.read(wire.subarray(i))];
    frames.finish();
    expect(messages.map((message) => message.toString("hex"))).toEqual(["11", "2233"]);
  }
});

test("rejects compression, empty or oversized bodies and partial frames", () => {
  for (const invalid of [
    [1, 0, 0, 0, 1, 0x11],
    [0, 0, 0, 0, 0],
    [0, 0, 0, 0, 129],
    [0, 255, 255, 255, 255],
    [0, 0, 0, 0],
    [0, 0, 0, 0, 2, 0x11],
  ]) {
    const frames = new Frames();
    expect(() => {
      Array.from(frames.read(Buffer.from(invalid)));
      frames.finish();
    }).toThrow("incompatible");
  }
});

test("only the exact launch method permits its 512-byte snapshot instead of 128 bytes", () => {
  const wire = Buffer.alloc(517);
  wire.writeUInt32BE(512, 1);
  const frames = new Frames(launchMethod);
  expect([...frames.read(wire)]).toEqual([Buffer.alloc(512)]);
  frames.finish();
  expect(() => [...new Frames(`${launchMethod}Extra`).read(wire)]).toThrow("incompatible");
  wire.writeUInt32BE(513, 1);
  expect(() => [...frames.read(wire.subarray(0, 5))]).toThrow("incompatible");
});
