import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { expect, test, vi } from "vitest";
import {
  HeaderSchema,
  ProviderControlReplySchema,
  ProviderControlRequestSchema,
} from "../generated/bunker/control/v1/control_pb";
import { sign, withSession } from "./client";
import { Frames, unary } from "./grpc";
import { providerControlMethod } from "./provider";
import { decodeProviderControl, providerCall } from "./provider-control";

vi.mock("./client", () => ({ sign: vi.fn(), withSession: vi.fn() }));
vi.mock("./grpc", async (original) => {
  const actual = await original<typeof import("./grpc")>();
  return { ...actual, unary: vi.fn() };
});

const profile = "a".repeat(64);
const requestId = "b".repeat(32);
const generation = (1n << 54n) + 1n;
const encode = (change = {}) =>
  Buffer.from(
    toBinary(
      ProviderControlReplySchema,
      create(ProviderControlReplySchema, {
        profile,
        requestId,
        generation,
        action: "read",
        state: "ready",
        preset: "local",
        revision: "c".repeat(64),
        ...change,
      }),
    ),
  );

test("binds each canonical reply to the requested action, profile, boot and exact request", () => {
  const decode = (raw: Buffer) =>
    decodeProviderControl(raw, profile, generation, requestId, "read");
  const good = encode();
  expect(decode(good).state).toBe("ready");
  for (const raw of [
    Buffer.alloc(0),
    Buffer.alloc(513),
    good.subarray(1),
    Buffer.concat([good, good]),
    Buffer.concat([good, Buffer.from([96, 1])]),
    encode({ profile: "other" }),
    encode({ requestId: "other" }),
    encode({ action: "save" }),
    encode({ generation: generation - 1n }),
  ])
    expect(() => decode(raw)).toThrow("incompatible");
  const wire = Buffer.alloc(good.length + 5);
  wire.writeUInt32BE(good.length, 1);
  wire.set(good, 5);
  expect([...new Frames(providerControlMethod).read(wire)]).toEqual([good]);
  expect(() => [...new Frames(`${providerControlMethod}Extra`).read(wire)]).toThrow("incompatible");
  wire.writeUInt32BE(513, 1);
  expect(() => [...new Frames(providerControlMethod).read(wire)]).toThrow("incompatible");
});

test("signs a challenge-bound boot and uses the lifecycle credential only for check and save", async () => {
  const target = { profile, dir: "/temporary", socket: "socket" };
  const signal = new AbortController().signal;
  vi.mocked(withSession).mockImplementation((_dir, _signal, _timeout, call) =>
    call({} as Parameters<typeof sign>[0], target),
  );
  vi.mocked(sign).mockImplementation(async (_session, _target, _role, path, encode, check) => {
    check?.(generation);
    return {
      path,
      generation,
      requestId,
      request: encode(create(HeaderSchema, { profile, requestId })),
    };
  });
  const change = { preset: "paused", revision: "a".repeat(64) } as const;
  for (const action of ["read", "check", "save"] as const) {
    const value = action === "save" ? change : undefined;
    vi.mocked(unary).mockResolvedValueOnce(encode({ action }));
    await providerCall(target.dir, signal, action, value);
    expect(vi.mocked(sign).mock.lastCall?.[2]).toBe(action === "read" ? "desktop" : "lifecycle");
    const [, path, raw] = vi.mocked(unary).mock.lastCall ?? [];
    expect(path).toBe(providerControlMethod);
    expect(fromBinary(ProviderControlRequestSchema, raw ?? new Uint8Array())).toMatchObject({
      header: { profile, requestId },
      action,
      generation,
      preset: value?.preset ?? "",
      revision: value?.revision ?? "",
    });
  }
  expect(() => providerCall(target.dir, signal, "check", change)).toThrow("denied");
  expect(() => providerCall(target.dir, signal, "save")).toThrow("denied");
  expect(unary).toHaveBeenCalledTimes(3);
});
