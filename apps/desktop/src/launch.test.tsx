import type { Connection, NodeStatus } from "@bunker/schemas";
import { NodeConsole } from "@bunker/ui";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import type { LaunchView } from "./bridge";
import { Launch, LaunchRecord, observeLaunch, readLaunch, watchEvidence } from "./launch";

const ready: NodeStatus = {
  profile: "lab",
  generation: "9007199254740993",
  state: "ready",
  cursor: "42",
  activeJobs: 0,
  connectedPeers: 0,
  capabilities: 15,
};
const pending = {
  ok: true,
  profile: ready.profile,
  generation: ready.generation,
  deployment: `dep-${"1".repeat(32)}`,
  state: "pending",
  plan: "2".repeat(64),
  ready: 0,
  retained: 0,
} as const;
const prepared = {
  ...pending,
  state: "prepared",
  release: "3".repeat(64),
  selection: "4".repeat(64),
  activation: "5".repeat(64),
} as const;
const committed = {
  ...prepared,
  state: "committed",
  approval: "6".repeat(64),
} as const;
const record = (view: LaunchView) => renderToStaticMarkup(<LaunchRecord view={view} />);
const epoch = Date.UTC(2026, 0, 1, 1, 2, 3);
const schedule = {
  handoverMS: String(epoch + 1040),
  scheduleExpiresMS: String(epoch + 60_000),
  clockErrorMS: "40",
};

afterEach(() => {
  vi.useRealTimers();
});

function Unexpected(): never {
  throw new Error("unexpected launch render");
}

test("launch is optional and its reader stays unmounted until Network opens", () => {
  const browser = renderToStaticMarkup(<NodeConsole platform="Browser" />);
  expect(browser).not.toContain("launch-tab");
  const desktop = renderToStaticMarkup(<NodeConsole platform="macOS" launch={<Unexpected />} />);
  expect(desktop).toMatch(/id="launch-tab" data-page="network"[^>]*aria-label="Network"/);
  expect(desktop).not.toMatch(/id="launch-tab"[^>]*aria-current=/);
  expect(desktop).toMatch(/id="settings-tab" data-page="settings"[^>]*aria-label="Settings"[^>]*aria-current="page"/);
  expect(desktop).not.toContain("launch-title");
});

test("the pending read hides identifiers and keeps the single refresh action focusable", () => {
  const getLaunch = vi.fn(async () => pending);
  const html = renderToStaticMarkup(
    <Launch
      client={{
        getLaunch,
        getAvailability: Unexpected,
        onReadInvalidated: Unexpected,
      }}
      connection={{ state: "online", status: ready }}
    />,
  );
  expect(html).not.toContain(ready.generation);
  expect(html).not.toContain("launch-session");
  expect(html).toContain("Launch status");
  expect(html).toContain("without contacting peers");
  expect(html).toContain("Reading the local launch record");
  expect(html).toMatch(/id="view-decision" aria-pressed="true"/);
  expect(html).toContain('id="view-standby"');
  expect(html).toContain('id="view-reader"');
  expect(html).toMatch(/id="refresh-launch"[^>]+aria-disabled="true"[^>]+aria-busy="true"/);
  expect(html).not.toMatch(/id="refresh-launch"[^>]+ disabled/);
  expect(getLaunch).not.toHaveBeenCalled();
});

const unavailable: Connection[] = [
  { state: "unavailable" },
  { state: "denied" },
  { state: "paused" },
  ...(["draining", "recovering", "degraded"] as const).map((state) => ({
    state: "online" as const,
    status: { ...ready, state },
  })),
];
test.each(unavailable)(
  "suppresses old identifiers when the session is not ready %#",
  (connection) => {
    const getLaunch = vi.fn(async () => committed);
    const html = renderToStaticMarkup(
      <Launch
        client={{
          getLaunch,
          getAvailability: Unexpected,
          onReadInvalidated: Unexpected,
        }}
        connection={connection}
      />,
    );
    expect(html).toMatch(/id="refresh-launch"[^>]+ disabled/);
    expect(html).toContain('role="status"');
    expect(html).toContain("needs a ready local node");
    expect(html).not.toContain("launch-identifiers");
    expect(html).not.toContain(ready.generation);
    expect(getLaunch).not.toHaveBeenCalled();
  },
);

test("displays exactly the recorded pins for each local decision and no action", () => {
  for (const [view, label, fields] of [
    [pending, "Pending", 2],
    [prepared, "Prepared", 5],
    [committed, "Committed", 6],
  ] as const) {
    const html = record(view);
    expect(html).toContain(`id="launch-state">${label}`);
    expect(html).toContain(view.plan);
    expect(html).toContain(view.deployment);
    expect(html.match(/<code>/g)).toHaveLength(fields);
    expect(html).toContain("No current evidence");
    expect(html).not.toMatch(
      /<button|<input|<a |Readiness claims|Remote retention claims|handover/i,
    );
    if (view.state !== "pending") {
      for (const digest of [view.release, view.selection, view.activation])
        expect(html).toContain(digest);
    }
    if (view.state === "committed") expect(html).toContain(view.approval);
    else expect(html).not.toContain("Approval SHA-256");
  }
  expect(record(prepared)).toContain("no recorded owner approval");
});

test("renders a proposed or approved handover without inferring standby health", () => {
  vi.useFakeTimers();
  vi.setSystemTime(epoch);
  const proposal = record({ ...prepared, schedule });
  expect(proposal).toContain("Proposed handover");
  expect(proposal).not.toContain("Approved handover");
  const fresh = {
    ...committed,
    schedule,
    ready: 3,
    retained: 2,
    validUntilMS: epoch + 1000,
  };
  const before = record(fresh);
  expect(before).toContain("Initial provider evidence");
  expect(before).toContain("Readiness claims");
  expect(before).toContain("Remote retention claims");
  expect(before).toContain("of 3");
  expect(before).toContain("of 2");
  expect(before).not.toContain("of 4");
  for (const tick of [1000, 1040, 60_000]) {
    vi.setSystemTime(epoch + tick);
    const html = record(fresh);
    expect(html).toContain("Approved handover");
    expect(html).toContain("Slot 1 handover");
    expect(html).toContain("2026-01-01 01:02:04.040 UTC");
    expect(html).toContain("2026-01-01 01:03:03.000 UTC");
    expect(html).toContain("±40 ms");
    expect(html).toContain("no evidence of standby readiness");
    expect(html).toContain("No current evidence");
    expect(html).not.toMatch(
      /Readiness claims|Remote retention claims|standby active|switch complete/i,
    );
    expect(html).toContain(committed.approval);
  }
});

test("denied reads explain the explicit local opt-in", () => {
  const html = record({ ok: false, error: "denied" });
  expect(html).toContain('id="launch-error"');
  expect(html).toContain('role="alert"');
  expect(html).toContain("--desktop-launch");
  expect(html).toContain("bunkerd run");
  expect(html).toContain("same profile");
  expect(html).toContain("Launch access denied");
  expect(html).toContain("already enabled");
  expect(html).not.toContain("access is off");
});

test("counts vanish at the exclusive deadline and the local commitment remains", () => {
  vi.useFakeTimers();
  vi.setSystemTime(epoch);
  const fresh = {
    ...committed,
    ready: 3,
    retained: 2,
    validUntilMS: epoch + 1000,
  };
  const html = record(fresh);
  expect(html).toContain('aria-live="polite"');
  expect(html).toContain("Readiness claims");
  expect(html).toContain("Remote retention claims");
  expect(html).toContain("01:02:04.000 UTC");
  for (const view of [
    { ...fresh, validUntilMS: epoch },
    { ...fresh, validUntilMS: epoch - 1 },
    { ...fresh, validUntilMS: epoch + 15001 },
    { ...fresh, ready: 9 },
    { ...fresh, retained: 0 },
  ]) {
    const stale = record(view);
    expect(stale).not.toMatch(/Readiness claims|Remote retention claims|Valid until/);
    expect(stale).toContain("No current evidence");
    expect(stale).toContain(committed.approval);
  }
  vi.advanceTimersByTime(1000);
  expect(record(fresh)).toContain("No current evidence");
});

test("evidence expires independently of refresh, and teardown leaves no timers", () => {
  vi.useFakeTimers();
  vi.setSystemTime(epoch);
  const events = new EventTarget();
  const expired = vi.fn();
  const stop = watchEvidence(epoch + 2000, expired, events);
  vi.advanceTimersByTime(1999);
  expect(expired).not.toHaveBeenCalled();
  vi.advanceTimersByTime(1);
  expect(expired).toHaveBeenCalledTimes(1);
  events.dispatchEvent(new Event("focus"));
  stop();
  watchEvidence(Date.now() + 2000, expired, events)();
  vi.advanceTimersByTime(3000);
  events.dispatchEvent(new Event("pageshow"));
  expect(vi.getTimerCount()).toBe(0);
  expect(expired).toHaveBeenCalledTimes(1);
});

test.each([-1, 3000])("returning after a clock change of %ims hides the counts", (delta) => {
  vi.useFakeTimers();
  vi.setSystemTime(epoch);
  const events = new EventTarget();
  const expired = vi.fn();
  watchEvidence(epoch + 2000, expired, events);
  vi.setSystemTime(epoch + delta);
  events.dispatchEvent(new Event("visibilitychange"));
  expect(expired).toHaveBeenCalledTimes(1);
  expect(vi.getTimerCount()).toBe(0);
});

test("discarded mounts do not request, and late responses cannot reach a new session", async () => {
  let resolve!: (value: LaunchView) => void;
  const old = new Promise<LaunchView>((complete) => {
    resolve = complete;
  });
  const getLaunch = vi.fn(() => old);
  const publish = vi.fn();
  readLaunch({ getLaunch }, ready.profile, ready.generation, publish)();
  const close = readLaunch({ getLaunch }, ready.profile, ready.generation, publish);
  await Promise.resolve();
  expect(getLaunch).toHaveBeenCalledTimes(1);
  expect(getLaunch).toHaveBeenCalledWith();
  close();
  resolve(committed);
  await old;
  expect(publish).not.toHaveBeenCalled();
});

function observe(getLaunch: () => Promise<LaunchView>) {
  const events = new EventTarget();
  const publish = vi.fn<(view: LaunchView | undefined) => void>();
  const unsubscribe = vi.fn();
  let invalidate!: () => void;
  const visibility = { visible: true };
  const observer = observeLaunch(
    {
      getLaunch,
      onReadInvalidated(callback) {
        invalidate = callback;
        return unsubscribe;
      },
    },
    ready,
    publish,
    events,
    () => visibility.visible,
  );
  return { ...observer, publish, visibility, invalidate, unsubscribe, events };
}

test("invalidation hides the record immediately, coalesces recovery and drops old results", async () => {
  vi.useFakeTimers();
  const getLaunch = vi.fn<() => Promise<LaunchView>>().mockResolvedValue(committed);
  getLaunch.mockResolvedValueOnce(pending);
  const { refresh, close, publish, events, invalidate, unsubscribe } = observe(getLaunch);
  await vi.advanceTimersByTimeAsync(0);
  expect(publish).toHaveBeenLastCalledWith(pending);
  invalidate();
  expect(publish).toHaveBeenLastCalledWith(undefined);
  invalidate();
  let finish!: (view: LaunchView) => void;
  getLaunch.mockReturnValueOnce(
    new Promise((resolve) => {
      finish = resolve;
    }),
  );
  events.dispatchEvent(new Event("focus"));
  await vi.advanceTimersByTimeAsync(250);
  expect(getLaunch).toHaveBeenCalledTimes(2);
  invalidate();
  refresh();
  events.dispatchEvent(new Event("pageshow"));
  await vi.advanceTimersByTimeAsync(500);
  expect(getLaunch).toHaveBeenCalledTimes(2);
  finish(prepared);
  await vi.advanceTimersByTimeAsync(250);
  expect(publish).not.toHaveBeenCalledWith(prepared);
  expect(publish).toHaveBeenLastCalledWith(committed);
  expect(getLaunch).toHaveBeenCalledTimes(3);
  invalidate();
  close();
  invalidate();
  refresh();
  events.dispatchEvent(new Event("focus"));
  await vi.advanceTimersByTimeAsync(30_000);
  expect(unsubscribe).toHaveBeenCalledOnce();
  expect(getLaunch).toHaveBeenCalledTimes(3);
  expect(vi.getTimerCount()).toBe(0);
});

test("a hidden session waits for return and consumes one fresh read on wake", async () => {
  vi.useFakeTimers();
  const getLaunch = vi.fn<() => Promise<LaunchView>>().mockResolvedValue(committed);
  getLaunch.mockResolvedValueOnce(prepared);
  const { visibility, invalidate, close, events, publish } = observe(getLaunch);
  await vi.advanceTimersByTimeAsync(0);
  expect(publish).toHaveBeenLastCalledWith(prepared);
  visibility.visible = false;
  invalidate();
  events.dispatchEvent(new Event("visibilitychange"));
  await vi.advanceTimersByTimeAsync(60_000);
  expect(getLaunch).toHaveBeenCalledTimes(1);
  expect(publish).toHaveBeenLastCalledWith(undefined);
  visibility.visible = true;
  events.dispatchEvent(new Event("visibilitychange"));
  invalidate();
  events.dispatchEvent(new Event("focus"));
  await vi.advanceTimersByTimeAsync(250);
  expect(getLaunch).toHaveBeenCalledTimes(2);
  expect(publish).toHaveBeenLastCalledWith(committed);
  close();
});

test("focus refresh is bounded, never polls denied reads, and permits explicit single-flight retry", async () => {
  vi.useFakeTimers();
  const getLaunch = vi.fn<() => Promise<LaunchView>>().mockResolvedValue(committed);
  const { refresh, close, events, publish } = observe(getLaunch);
  await vi.advanceTimersByTimeAsync(0);
  for (let i = 0; i < 10; i++) {
    events.dispatchEvent(new Event("focus"));
    await vi.advanceTimersByTimeAsync(1_000);
  }
  expect(getLaunch).toHaveBeenCalledTimes(1);
  getLaunch.mockResolvedValueOnce({ ok: false, error: "denied" });
  events.dispatchEvent(new Event("focus"));
  events.dispatchEvent(new Event("pageshow"));
  await vi.advanceTimersByTimeAsync(250);
  expect(publish).toHaveBeenLastCalledWith({ ok: false, error: "denied" });
  await vi.advanceTimersByTimeAsync(60_000);
  events.dispatchEvent(new Event("focus"));
  await vi.advanceTimersByTimeAsync(1_000);
  expect(getLaunch).toHaveBeenCalledTimes(2);
  refresh();
  refresh();
  await vi.advanceTimersByTimeAsync(0);
  expect(getLaunch).toHaveBeenCalledTimes(3);
  expect(publish).toHaveBeenLastCalledWith(committed);
  close();
});

test("stale profile, stale boot, invalid pins and private errors do not render", async () => {
  async function load(getLaunch: () => Promise<LaunchView>) {
    return await new Promise<LaunchView>((resolve) => {
      readLaunch({ getLaunch }, ready.profile, ready.generation, resolve);
    });
  }
  for (const view of [
    { ...prepared, profile: "other" },
    { ...committed, generation: "9007199254740992" },
  ]) {
    expect(await load(async () => view)).toEqual({ ok: false, error: "stale" });
  }
  expect(await load(async () => ({ ...committed, approval: "private input" }))).toEqual({
    ok: false,
    error: "incompatible",
  });
  for (const bad of [
    { ...pending, schedule },
    { ...prepared, schedule: { ...schedule, clockErrorMS: "040" } },
    { ...committed, schedule: { ...schedule, handoverMS: "private input" } },
    {
      ...committed,
      schedule,
      validUntilMS: epoch + 1001,
      ready: 3,
      retained: 2,
    },
  ]) {
    expect(await load(async () => bad)).toEqual({
      ok: false,
      error: "incompatible",
    });
  }
  expect(await load(async () => ({ ...committed, schedule }))).toEqual({
    ...committed,
    schedule,
  });
  const failure = await load(async () => {
    throw new Error("private input");
  });
  expect(failure).toEqual({ ok: false, error: "unavailable" });
  expect(record(failure)).not.toContain("private input");
  expect(await load(async () => committed)).toEqual(committed);
});
