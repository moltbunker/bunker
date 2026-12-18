import { create, toBinary } from "@bufbuild/protobuf";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import type { ProviderView } from "./bridge";
import { decodeProvider } from "./control/provider";
import { ProviderStatusSchema } from "./generated/bunker/control/v1/control_pb";
import { observeProvider, Provider, ProviderReport } from "./provider";

const generation = 9007199254740993n;
const current = { profile: "lab", generation: String(generation) };
const values = {
  profile: current.profile,
  generation,
  reason: "battery",
  maxJobs: 4,
  memoryBytes: 2n << 30n,
  storageBytes: 512n << 20n,
  trafficBytesPerSecond: 1n << 20n,
  heldJobs: 1,
  heldMemoryBytes: 512n << 20n,
  heldStorageBytes: 128n << 20n,
};
function wire(changes = {}) {
  return Buffer.from(
    toBinary(ProviderStatusSchema, create(ProviderStatusSchema, { ...values, ...changes })),
  );
}
const decode = (raw: Buffer) => decodeProvider(raw, current.profile, generation);
const view = decode(wire());

afterEach(() => vi.useRealTimers());

test("provider RPC checks canonical encoding, exact session and reservation bounds", () => {
  expect(view).toMatchObject({ ...current, heldJobs: 1, memoryBytes: 2 ** 31 });
  for (const change of [
    { profile: "another" },
    { generation: generation - 1n },
    { reason: "invalid" },
    { reason: "disabled" },
    { maxJobs: 257 },
    { heldJobs: 0 },
    { heldJobs: 5 },
    { heldMemoryBytes: 0n },
    { heldMemoryBytes: 3n << 30n },
    { heldStorageBytes: 513n << 20n },
    { heldTrafficBytesPerSecond: 2n << 20n },
    { reason: "ready", heldJobs: 4 },
    { reason: "ready", heldMemoryBytes: values.memoryBytes },
    { storageBytes: 1n << 51n },
    { memoryBytes: 1n << 41n },
    { trafficBytesPerSecond: 1n << 41n },
  ])
    expect(() => decode(wire(change))).toThrow();
  for (const raw of [
    Buffer.alloc(513),
    Buffer.alloc(0),
    Buffer.concat([wire(), wire()]),
    Buffer.concat([wire(), Buffer.from([96, 1])]),
  ])
    expect(() => decode(raw)).toThrow();
});

test("battery, missing telemetry, drain and denied access explain recovery and show no false readiness", () => {
  for (const [reason, copy] of [
    ["battery", "Connect this Mac to power"],
    ["telemetry", "missing or stale"],
    ["draining", "Restart the daemon"],
    ["sleep", "host wakes"],
    ["disk", "disk space"],
    ["memory", "Free up memory"],
    ["capacity", "release its reservation"],
  ]) {
    const html = renderToStaticMarkup(
      <ProviderReport data={decode(wire({ reason }))} paper={false} />,
    );
    expect(html).toContain(copy);
    expect(html).toContain("512 MiB");
    expect(html).not.toContain("Accepting local reservations");
  }
  const client = { onReadInvalidated: vi.fn(), getProviderStatus: vi.fn() };
  const denied = renderToStaticMarkup(
    <Provider client={client} connection={{ state: "denied" }} />,
  );
  expect(denied).toContain("denied this read");
  expect(denied).not.toContain("<meter");
  expect(client.getProviderStatus).not.toHaveBeenCalled();
});

test("discard interrupted replies and expire hidden readings without polling a denied session", async () => {
  vi.useFakeTimers();
  let invalidate = () => {};
  let visible = true;
  let resolve!: (value: ProviderView) => void;
  const delayed = new Promise<ProviderView>((finish) => {
    resolve = finish;
  });
  const getProviderStatus = vi
    .fn<() => Promise<ProviderView>>()
    .mockReturnValueOnce(delayed)
    .mockResolvedValueOnce(view)
    .mockResolvedValueOnce({ ok: false, error: "denied" });
  const publish = vi.fn();
  const events = new EventTarget();
  const observe = observeProvider(
    {
      getProviderStatus,
      onReadInvalidated(fn) {
        invalidate = fn;
        return () => {
          invalidate = () => {};
        };
      },
    },
    current,
    publish,
    events,
    () => visible,
  );
  await vi.advanceTimersByTimeAsync(1);
  invalidate();
  resolve({ ...view, reason: "ready" });
  await vi.advanceTimersByTimeAsync(300);
  expect(publish).not.toHaveBeenCalledWith(expect.objectContaining({ reason: "ready" }));
  expect(publish).toHaveBeenLastCalledWith(view);
  visible = false;
  await vi.advanceTimersByTimeAsync(15_000);
  expect(publish).toHaveBeenLastCalledWith({ ok: false, error: "stale" });
  expect(getProviderStatus).toHaveBeenCalledTimes(2);
  visible = true;
  events.dispatchEvent(new Event("visibilitychange"));
  await vi.advanceTimersByTimeAsync(300);
  expect(publish).toHaveBeenLastCalledWith({ ok: false, error: "denied" });
  await vi.advanceTimersByTimeAsync(30_000);
  expect(getProviderStatus).toHaveBeenCalledTimes(3);
  observe.close();
});

test("never project a report from another generation", async () => {
  const publish = vi.fn();
  const observer = observeProvider(
    {
      getProviderStatus: async () => ({ ...view, generation: "3" }),
      onReadInvalidated: () => () => {},
    },
    current,
    publish,
    new EventTarget(),
    () => true,
  );
  await new Promise<void>((end) => queueMicrotask(() => queueMicrotask(end)));
  expect(publish).toHaveBeenLastCalledWith({ ok: false, error: "stale" });
  observer.close();
});
