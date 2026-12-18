import { BookOpen, ClipboardCheck, RefreshCw, ShieldCheck } from "@bunker/ui/icons";
import type { Connection, NodeStatus } from "@bunker/schemas";
import { useLayoutEffect, useRef, useState } from "react";
import {
  type AvailabilityRole,
  type AvailabilityView,
  type DesktopBridge,
  type LaunchSchedule,
  type LaunchView,
  type PlanPreviewError,
  type ProviderView,
  type ReviewView,
  validLaunchSchedule,
} from "./bridge";
import { AvailabilityRecord } from "./availability";
import "./launch.css";

type Reader = Pick<DesktopBridge, "getLaunch" | "onReadInvalidated">;
type Panel = "decision" | AvailabilityRole;
type Client = Reader & Pick<DesktopBridge, "getAvailability">;
type Snapshot = Extract<LaunchView, { ok: true }>;
type Session = Pick<NodeStatus, "profile" | "generation">;

const messages: Record<PlanPreviewError, string> = {
  denied: "Launch access denied",
  busy: "The local reader is busy. Wait a moment, then refresh.",
  unavailable: "The daemon could not read the launch record. Check Overview and retry.",
  timeout: "The local read timed out. Refresh to try again.",
  stale: "The node session changed. Refresh to read the current record.",
  incompatible: "The response was incompatible. Check the desktop and daemon versions.",
  native: "The local connector is unavailable. Check your installation.",
  invalid: "The daemon could not accept this read. Check the desktop and daemon versions.",
};

const decisions = {
  pending: ["Pending", "This node has a deployment record and no prepared launch schedule."],
  prepared: ["Prepared", "This node has a launch schedule and no recorded owner approval."],
  committed: ["Committed", "The daemon recorded the owner's approval for this launch."],
} as const;

// Only project known public identifiers. The main process verifies the
// wire message, including the state-specific commitments, before IPC.
function bound(view: LaunchView, profile: string, generation: string): LaunchView {
  if (!view.ok) {
    return Object.hasOwn(messages, view.error) ? view : { ok: false, error: "incompatible" };
  }
  if (view.profile !== profile || view.generation !== generation) {
    return { ok: false, error: "stale" };
  }
  const pins = [view.plan];
  if (view.state !== "pending")
    pins.push(view.release ?? "", view.selection ?? "", view.activation ?? "");
  if (view.state === "committed") pins.push(view.approval ?? "");
  if (
    !Object.hasOwn(decisions, view.state) ||
    !/^dep-[0-9a-f]{32}$/.test(view.deployment) ||
    !pins.every((pin) => /^[0-9a-f]{64}$/.test(pin)) ||
    (view.schedule !== undefined &&
      (view.state === "pending" ||
        !Number.isSafeInteger(view.validUntilMS ?? 0) ||
        !validLaunchSchedule(view.schedule, BigInt(view.validUntilMS ?? 0))))
  )
    return { ok: false, error: "incompatible" };
  return view;
}

// Defer the first read until the mount survives StrictMode's setup/cleanup.
// A switched session or closed tab discards even a late error from this read.
export function readLaunch(
  client: Pick<Reader, "getLaunch">,
  profile: string,
  generation: string,
  publish: (view: LaunchView) => void,
) {
  return readOnce<LaunchView>(
    () => client.getLaunch().then((view) => bound(view, profile, generation)),
    publish,
  );
}

export function readOnce<T extends LaunchView | AvailabilityView | ProviderView | ReviewView>(
  read: () => Promise<T>,
  publish: (view: T | Extract<LaunchView, { ok: false }>) => void,
) {
  let active = true;
  queueMicrotask(async () => {
    if (!active) return;
    let view: T | Extract<LaunchView, { ok: false }>;
    try {
      view = await read();
    } catch {
      view = { ok: false, error: "unavailable" };
    }
    if (active) publish(view);
  });
  return () => {
    active = false;
  };
}

// Invalidation can arrive before the status poll observes a disconnect, or
// even between two polls of the same boot. Drop the record immediately and
// drain an outstanding read before requesting a replacement.
export function observeLaunch(
  client: Reader,
  session: Session,
  publish: (view: LaunchView | undefined) => void,
  events: EventTarget,
  visible: () => boolean,
) {
  return observeRead(
    client,
    (callback) => readLaunch(client, session.profile, session.generation, callback),
    publish,
    events,
    visible,
  );
}

export function observeRead<T extends LaunchView | AvailabilityView | ProviderView | ReviewView>(
  client: Pick<Reader, "onReadInvalidated">,
  read: (callback: (view: T) => void) => () => void,
  publish: (view: T | undefined) => void,
  events: EventTarget,
  visible: () => boolean,
) {
  let closed = false;
  let invalidated = true;
  let hasRecord = false;
  let nextFocus = 0;
  let cancel: (() => void) | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;

  function refresh() {
    if (closed || cancel || !visible()) return;
    clearTimeout(timer);
    timer = undefined;
    invalidated = false;
    hasRecord = false;
    publish(undefined);
    cancel = read((view) => {
      cancel = undefined;
      if (invalidated) {
        recover();
        return;
      }
      hasRecord = view.ok;
      // Repeated window switches should leave room in the main process's
      // twelve reads per minute for explicit requests. Never poll on error.
      nextFocus = performance.now() + 10_000;
      publish(view);
    });
  }
  function recover() {
    if (closed || cancel || timer !== undefined || !visible()) return;
    if (!invalidated && (!hasRecord || performance.now() < nextFocus)) return;
    // Focus, visibility and unlock often arrive together.
    timer = setTimeout(() => {
      timer = undefined;
      refresh();
    }, 250);
  }
  const unsubscribe = client.onReadInvalidated(() => {
    if (closed) return;
    invalidated = true;
    hasRecord = false;
    publish(undefined);
    recover();
  });
  events.addEventListener("focus", recover);
  events.addEventListener("visibilitychange", recover);
  events.addEventListener("pageshow", recover);
  refresh();
  return {
    refresh,
    close() {
      closed = true;
      clearTimeout(timer);
      cancel?.();
      unsubscribe();
      events.removeEventListener("focus", recover);
      events.removeEventListener("visibilitychange", recover);
      events.removeEventListener("pageshow", recover);
    },
  };
}

// A single snapshot can lose evidence but never regain it. Recheck on
// window resume and keep clock rollback from extending the original lifetime.
export function watchEvidence(until: number, expire: () => void, events: EventTarget) {
  const started = Date.now();
  const end = performance.now() + (until - started);
  let timer: ReturnType<typeof setTimeout> | undefined;
  function stop() {
    clearTimeout(timer);
    events.removeEventListener("visibilitychange", check);
    events.removeEventListener("focus", check);
    events.removeEventListener("pageshow", check);
  }
  function check() {
    clearTimeout(timer);
    const now = Date.now();
    const remaining = Math.min(end - performance.now(), until - now);
    if (now < started || remaining <= 0 || !Number.isSafeInteger(until) || remaining > 15_000) {
      stop();
      expire();
      return;
    }
    timer = setTimeout(check, Math.ceil(remaining));
  }
  events.addEventListener("visibilitychange", check);
  events.addEventListener("focus", check);
  events.addEventListener("pageshow", check);
  check();
  return stop;
}

function Evidence({ view }: { view: Snapshot }) {
  const [expired, setExpired] = useState(false);
  const until = view.validUntilMS;
  useLayoutEffect(() => {
    if (until !== undefined) return watchEvidence(until, () => setExpired(true), window);
  }, [until]);
  const now = Date.now();
  const current =
    !expired &&
    view.state !== "pending" &&
    until !== undefined &&
    Number.isSafeInteger(until) &&
    until > now &&
    until <= now + 15_000 &&
    (view.ready === 2 || view.ready === 3) &&
    view.retained === 2;
  const stamp = current ? new Date(until).toISOString() : undefined;
  return (
    <div id="launch-evidence" aria-live="polite" aria-atomic="true">
      <h2>{view.schedule ? "Initial provider evidence" : "Provider evidence"}</h2>
      {stamp ? (
        <>
          <dl className="launch-counts">
            <div>
              <dt>Readiness claims</dt>
              <dd>
                {view.ready} <span>of 3</span>
              </dd>
            </div>
            <div>
              <dt>Remote retention claims</dt>
              <dd>
                {view.retained} <span>of 2</span>
              </dd>
            </div>
          </dl>
          <p>
            Valid until <time dateTime={stamp}>{stamp.slice(11, -1)} UTC</time>
          </p>
        </>
      ) : (
        <>
          <strong>No current evidence</strong>
          <p>
            {view.state === "pending"
              ? "Readiness and retention have yet to be verified."
              : view.state === "committed"
                ? "Launch checks expired or the daemon restarted. Use a public query to check service availability."
                : "Refresh after the requester prepares fresh evidence."}
          </p>
        </>
      )}
    </div>
  );
}

function ScheduleTime({ ms }: { ms: string }) {
  // The decoder bounds timestamps to UTC year 9999, within exact JS integers.
  const iso = new Date(Number(ms)).toISOString();
  return <time dateTime={iso}>{iso.slice(0, -1).replace("T", " ")} UTC</time>;
}

// A local schedule is not an observation of the remote standby. Keep these
// times static even if a window boundary passes while the tab remains open.
function Handover({ schedule, approved }: { schedule: LaunchSchedule; approved: boolean }) {
  return (
    <div id="launch-schedule">
      <h2>{approved ? "Approved handover" : "Proposed handover"}</h2>
      <dl>
        <div>
          <dt>Slot 1 handover</dt>
          <dd>
            <ScheduleTime ms={schedule.handoverMS} />
          </dd>
        </div>
        <div>
          <dt>Schedule ends</dt>
          <dd>
            <ScheduleTime ms={schedule.scheduleExpiresMS} />
          </dd>
        </div>
        <div>
          <dt>Local clock error bound</dt>
          <dd>±{schedule.clockErrorMS} ms</dd>
        </div>
      </dl>
      <p>
        Four providers share three slots. This record includes no evidence of standby readiness,
        retention or service.
      </p>
    </div>
  );
}

function Identifiers({ view }: { view: Snapshot }) {
  const rows: Array<[string, string | undefined]> = [
    ["Deployment", view.deployment],
    ["Plan SHA-256", view.plan],
  ];
  if (view.state !== "pending") {
    rows.push(
      ["Release SHA-256", view.release],
      ["Selection SHA-256", view.selection],
      ["Activation SHA-256", view.activation],
    );
  }
  if (view.state === "committed") rows.push(["Approval SHA-256", view.approval]);
  return (
    <div id="launch-identifiers">
      <h2>Public identifiers</h2>
      <dl className="node-fields">
        {rows.map(([label, digest]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>
              <code>{digest}</code>
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function LaunchRecord({ view }: { view: LaunchView }) {
  if (!view.ok) {
    return (
      <article id="launch-error" className="launch-message" role="alert">
        {view.error === "denied" ? (
          <>
            <h2>{messages.denied}</h2>
            <p>
              Check that the desktop and daemon use the same profile. The operator can allow
              read-only access for this boot by adding <code>--desktop-launch</code> to the{" "}
              <code>bunkerd run</code> command for the requester or first-slot resume. If access is
              already enabled, check the desktop connection and reconnect.
            </p>
          </>
        ) : (
          <p>{messages[view.error]}</p>
        )}
      </article>
    );
  }
  const [state, detail] = decisions[view.state];
  return (
    <article aria-label="Local launch record">
      <div className="launch-decision">
        <div role="status">
          <span className="launch-label">Launch decision</span>
          <h2 id="launch-state">{state}</h2>
          <p>{detail}</p>
        </div>
        <Evidence key={view.validUntilMS} view={view} />
      </div>
      {view.schedule && <Handover schedule={view.schedule} approved={view.state === "committed"} />}
      <Identifiers view={view} />
    </article>
  );
}

function LaunchSession({
  client,
  session,
  panel,
  select,
}: {
  client: Client;
  session?: Session;
  panel: Panel;
  select: (next: Panel) => void;
}) {
  type Report = LaunchView | AvailabilityView;
  const [observed, setObserved] = useState<{
    view: Report;
    at: string;
    panel: Panel;
  }>();
  const reads = useRef<ReturnType<typeof observeLaunch> | undefined>(undefined);
  const view = observed?.panel === panel ? observed.view : undefined;
  const pending = !view;
  const profile = session?.profile;
  const generation = session?.generation;
  useLayoutEffect(() => {
    if (!profile || !generation) return;
    const show = (view: Report | undefined) =>
      setObserved(view && { view, panel, at: new Date().toISOString() });
    const visible = () => !document.hidden;
    const observer =
      panel === "decision"
        ? observeLaunch(client, { profile, generation }, show, window, visible)
        : observeRead<AvailabilityView>(
            client,
            (callback) =>
              readOnce<AvailabilityView>(async (): Promise<AvailabilityView> => {
                const value = await client.getAvailability(panel);
                if (
                  value.ok &&
                  (value.profile !== profile ||
                    value.generation !== generation ||
                    value.role !== panel)
                ) {
                  return { ok: false, error: "stale" };
                }
                return value;
              }, callback),
            show,
            window,
            visible,
          );
    reads.current = observer;
    return () => {
      reads.current = undefined;
      observer.close();
    };
  }, [client, panel, profile, generation]);
  return (
    <section className="launch-page" aria-labelledby="launch-title">
      <div className="launch-heading">
        <h1 id="launch-title">Launch status</h1>
        <button
          id="refresh-launch"
          type="button"
          disabled={!session}
          aria-disabled={!session || pending}
          aria-busy={!!session && pending}
          onClick={() => {
            if (!pending) reads.current?.refresh();
          }}
        >
          <RefreshCw aria-hidden="true" />
          {session && pending ? "Refreshing…" : "Refresh"}
        </button>
      </div>
      <p className="launch-subtitle">
        Refresh reads this Mac without contacting peers. This snapshot cannot confirm live serving
        status.
      </p>
      <fieldset className="launch-panels" aria-label="Launch views">
        {(["decision", "reader", "standby"] as const).map((id) => (
          <button
            type="button"
            key={id}
            id={`view-${id}`}
            aria-pressed={id === panel}
            onClick={() => select(id)}
          >
            {id === "decision" ? <ClipboardCheck aria-hidden="true" /> : id === "reader" ? <BookOpen aria-hidden="true" /> : <ShieldCheck aria-hidden="true" />}
            {{ decision: "Decision", reader: "Reader", standby: "Standby" }[id]}
          </button>
        ))}
      </fieldset>
      {!session ? (
        <article className="launch-message" role="status">
          <p>Launch status needs a ready local node. Check Overview for its status.</p>
        </article>
      ) : (
        <>
          {observed && view?.ok && (
            <dl className="launch-session">
              <div>
                <dt>Profile</dt>
                <dd>{profile}</dd>
              </div>
              <div>
                <dt>Generation</dt>
                <dd>{generation}</dd>
              </div>
              <div>
                <dt>Last observed</dt>
                <dd>
                  {"role" in view ? (
                    view.observedMS ? (
                      <ScheduleTime ms={String(view.observedMS)} />
                    ) : (
                      "Clock uncertain"
                    )
                  ) : (
                    <time dateTime={observed.at}>
                      {observed.at.slice(0, 19).replace("T", " ")} UTC
                    </time>
                  )}
                </dd>
              </div>
            </dl>
          )}
          {!view ? (
            <article className="launch-message" role="status">
              <p>
                {panel === "decision"
                  ? "Reading the local launch record…"
                  : "Reading local availability…"}
              </p>
            </article>
          ) : view.ok ? (
            "role" in view ? (
              <AvailabilityRecord view={view} />
            ) : (
              <LaunchRecord view={view} />
            )
          ) : panel === "decision" ? (
            <LaunchRecord view={view} />
          ) : (
            <article id="launch-error" className="launch-message" role="alert">
              {view.error === "denied" ? (
                <p>
                  To share local diagnostics for this boot, start the reader or standby with{" "}
                  <code>--desktop-availability</code> and open its profile in Bunker.
                </p>
              ) : view.error === "unavailable" ? (
                <p>
                  This node could not read {panel} status. Check that the selected profile runs as a{" "}
                  {panel} and refresh.
                </p>
              ) : (
                <p>{messages[view.error] ?? messages.incompatible}</p>
              )}
            </article>
          )}
        </>
      )}
    </section>
  );
}

export function Launch({ client, connection }: { client: Client; connection: Connection }) {
  const [panel, select] = useState<Panel>("decision");
  const shared = { client, panel, select };
  if (connection.state !== "online" || connection.status.state !== "ready") {
    return <LaunchSession key="offline" {...shared} />;
  }
  const { profile, generation } = connection.status;
  return <LaunchSession key={`${profile}/${generation}`} {...shared} session={connection.status} />;
}
