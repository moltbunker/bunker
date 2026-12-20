import { RefreshCw } from "@bunker/ui/icons";
import type { Connection, NodeStatus } from "@bunker/schemas";
import { useLayoutEffect, useRef, useState } from "react";
import type { DesktopBridge, PlanPreviewError, ProviderView } from "./bridge";
import { observeRead, readOnce, watchEvidence } from "./launch";
import "./provider.css";

type Client = Pick<DesktopBridge, "getProviderStatus" | "onReadInvalidated">;
type Snapshot = Extract<ProviderView, { ok: true }>;
type Session = Pick<NodeStatus, "profile" | "generation">;

const states: Record<Snapshot["reason"], [string, string]> = {
  ready: [
    "Accepting local reservations",
    "Every job must still fit the budget and have permission to run.",
  ],
  disabled: [
    "New jobs disabled",
    "This boot has no job slots or memory budget. Check the saved limits before starting again.",
  ],
  battery: [
    "Paused on battery",
    "Connect this Mac to power. The scheduler checks power again before accepting new work.",
  ],
  telemetry: [
    "Host readings unavailable",
    "Power, memory or storage readings are missing or stale. New jobs wait for a fresh sample.",
  ],
  sleep: ["Waiting for wake", "New jobs resume after the host wakes and reports fresh readings."],
  memory: ["Memory pressure", "New jobs are paused. Free up memory or let other workloads finish."],
  disk: [
    "Storage pressure",
    "New jobs are paused. Check available disk space on the profile volume.",
  ],
  capacity: ["Capacity in use", "Wait for a job to finish or a lease to release its reservation."],
  draining: [
    "Draining",
    "The node is finishing existing work. Restart the daemon to accept new jobs.",
  ],
};

const errors: Record<PlanPreviewError, string> = {
  denied: "The daemon denied this read. Check the desktop’s access to this profile.",
  incompatible:
    "The daemon did not return a supported provider report. Check that the app and daemon versions match.",
  invalid: "The daemon rejected this request. Check the installed version.",
  stale:
    "The previous reading has expired or the node restarted. Refresh to check the current boot.",
  busy: "The node is busy. Wait a moment, then refresh.",
  unavailable: "The node is unavailable. Reconnect in Overview, then refresh.",
  timeout: "The request timed out. Check the node and refresh.",
  native: "The local connector is unavailable. Check your installation.",
};

function bytes(value: number) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let unit = 0;
  while (value >= 1024 && value % 1024 === 0 && unit < units.length - 1) {
    value /= 1024;
    unit++;
  }
  return `${value.toLocaleString("en-US")} ${units[unit]}`;
}

function Resource({
  name,
  held,
  limit,
  format,
}: {
  name: string;
  held: number;
  limit: number;
  format: (value: number) => string;
}) {
  return (
    <div>
      <dt>{name}</dt>
      <dd>
        <span>
          <span className="sr-held">Held </span>
          {format(held)}
        </span>
        <meter
          aria-label={`${name} reserved`}
          min={0}
          max={limit || 1}
          value={held}
          aria-valuetext={limit ? `${format(held)} of ${format(limit)}` : "Disabled"}
        />
        <strong>
          <span className="sr-held">Limit </span>
          {limit === 0 ? "Off" : format(limit)}
        </strong>
      </dd>
    </div>
  );
}

export function ProviderReport({ data, paper }: { data: Snapshot; paper: boolean }) {
  const [title, detail] = states[data.reason];
  return (
    <article className="provider-report">
      <div className="provider-summary" role="status">
        <p className={data.reason === "ready" ? "node-status online" : "node-status"}>{title}</p>
        <p>{detail}</p>
      </div>
      <div className="provider-budget">
        <div className="provider-labels" aria-hidden="true">
          <span>Resource</span>
          <span>Held</span>
          <span>Boot limit</span>
        </div>
        <dl>
          <Resource name="Job slots" held={data.heldJobs} limit={data.maxJobs} format={String} />
          <Resource
            name="Memory"
            held={data.heldMemoryBytes}
            limit={data.memoryBytes}
            format={bytes}
          />
          <Resource
            name="Storage"
            held={data.heldStorageBytes}
            limit={data.storageBytes}
            format={bytes}
          />
          <Resource
            name="Traffic"
            held={data.heldTrafficBytesPerSecond}
            limit={data.trafficBytesPerSecond}
            format={(n) => `${bytes(n)}/s`}
          />
        </dl>
      </div>
      <p className="provider-foot">
        {paper
          ? "The paper index uses one local slot and no network traffic. Start without it to use the saved limits."
          : "Held resources include local jobs and provider leases. These limits alone do not enable hosting."}
      </p>
    </article>
  );
}

export function observeProvider(
  client: Client,
  session: Session,
  publish: (view?: ProviderView) => void,
  events: EventTarget,
  visible: () => boolean,
) {
  let clear: (() => void) | undefined;
  const reader = observeRead<ProviderView>(
    client,
    (callback) =>
      readOnce<ProviderView>(async () => {
        const result = await client.getProviderStatus();
        if (!result.ok)
          return Object.hasOwn(errors, result.error)
            ? result
            : { ok: false, error: "incompatible" };
        if (result.profile !== session.profile || result.generation !== session.generation)
          return { ok: false, error: "stale" };
        if (!Object.hasOwn(states, result.reason)) return { ok: false, error: "incompatible" };
        return result;
      }, callback),
    (view) => {
      clear?.();
      clear = undefined;
      publish(view);
      if (view?.ok) {
        clear = watchEvidence(
          Date.now() + 15_000,
          () => {
            publish({ ok: false, error: "stale" });
            if (visible()) reader.refresh();
          },
          events,
        );
      }
    },
    events,
    visible,
  );
  return {
    refresh: reader.refresh,
    close() {
      clear?.();
      reader.close();
    },
  };
}

function Current({ client, status }: { client: Client; status: NodeStatus }) {
  const [view, setView] = useState<ProviderView>();
  // When the last answer came, and whether Refresh asked for it, so a press
  // always shows that it asked again, even within the same second.
  const [checked, setChecked] = useState<{ at: Date; manual: number }>();
  const refreshes = useRef(0);
  const observer = useRef<ReturnType<typeof observeProvider> | undefined>(undefined);
  const { profile, generation } = status;
  useLayoutEffect(() => {
    const current = observeProvider(
      client,
      { profile, generation },
      (next) => {
        setView(next);
        // The observer publishes undefined when it starts a read. Only a
        // response can complete the refresh, even on a very fast local node.
        setChecked(next ? { at: new Date(), manual: refreshes.current } : undefined);
      },
      window,
      () => document.visibilityState === "visible",
    );
    observer.current = current;
    return () => {
      current.close();
      observer.current = undefined;
    };
  }, [client, profile, generation]);
  return (
    <>
      <div className="provider-heading">
        <p aria-live="polite">Boot {generation} · Scheduler reservations{checked && <>
          {" · Checked "}{checked.at.toLocaleTimeString([], { hour12: false })}
          {checked.manual > 0 && ` · Refresh ${checked.manual}`}
        </>}</p>
        <button type="button" disabled={!view} onClick={() => {
            refreshes.current++;
            observer.current?.refresh();
          }}>
          <RefreshCw aria-hidden="true" />
          Refresh
        </button>
      </div>
      {!view ? (
        <p role="status">Reading provider limits…</p>
      ) : view.ok ? (
        <ProviderReport data={view} paper={!!status.localPaper} />
      ) : (
        <p role="alert">{errors[view.error]}</p>
      )}
    </>
  );
}

export function Provider({ client, connection }: { client: Client; connection: Connection }) {
  const status = connection.state === "online" ? connection.status : undefined;
  const local = connection.state === "local-offline" || connection.state === "local-failed";
  return (
    <section className="provider-page" aria-labelledby="provider-title">
      <h1 id="provider-title">Provider capacity</h1>
      {status && (status.state === "ready" || status.state === "draining") ? (
        <Current
          key={[status.profile, status.generation, status.state].join("/")}
          client={client}
          status={status}
        />
      ) : (
        <p role="status">
          {local
            ? "Start the local node to see the limits in use."
            : connection.state === "denied"
              ? errors.denied
              : "Waiting for a connected node. Check Overview for connection details."}
        </p>
      )}
      <aside>
        <h2>Changing limits</h2>
        <p>
          For the bundled Mac profile, stop the node and choose{" "}
          <strong>Node → Provider limits…</strong> in the menu bar. Changes apply at the next start.
          Other profiles use their own node.toml.
        </p>
      </aside>
    </section>
  );
}
