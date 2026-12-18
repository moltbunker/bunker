import { Plus, RefreshCw } from "@bunker/ui/icons";
import type { Connection, NodeStatus } from "@bunker/schemas";
import { useLayoutEffect, useRef, useState } from "react";
import type { DesktopBridge, PlanPreviewError, ReleaseRecord, ReviewView } from "./bridge";
import { observeRead, readOnce, watchEvidence } from "./launch";
import "./agents.css";

type Client = Pick<DesktopBridge, "getNodeReview" | "onReadInvalidated">;
type Data = Extract<ReviewView, { ok: true }>;

const errors: Record<PlanPreviewError, string> = {
  denied:
    "The desktop needs permission to read these records. For a separate daemon, enable --desktop-review when starting the node.",
  stale: "The last report expired or the daemon restarted. Refresh to check the current boot.",
  unavailable:
    "The node could not verify its records. Check the profile and current enrollment before retrying.",
  timeout: "The node took too long to check the records. Try again when it is less busy.",
  busy: "Another report is being read. Wait a moment and refresh.",
  native: "The local connector is unavailable. Check your installation.",
  incompatible:
    "The report did not match the desktop contract. Check that the app and daemon versions match.",
  invalid: "The daemon rejected this read. Check the selected node in Overview.",
};
const labels = {
  "model-complete": "Model completion",
  "email-send": "Send email",
  "repository-read": "Read repository",
};
const grantStates = { current: "Current", future: "Not yet active", expired: "Expired" };
const decisions = {
  approved: "Approved",
  activated: "Activation pinned",
  revoked: "Revoked",
  imported: "Imported",
};

function expiry(seconds: string) {
  const ms = BigInt(seconds) * 1000n;
  if (ms > 8_640_000_000_000_000n) return `Unix ${seconds}`;
  return new Date(Number(ms)).toISOString().replace("T", " ").replace(".000Z", " UTC");
}

export function securityAlerts(view: Data) {
  const alerts: string[] = [];
  if (view.quarantined)
    alerts.push(
      "Worker quarantine is active. Check the affected release and resource limits before retrying.",
    );
  if (view.strikes)
    alerts.push(
      "The worker recorded recent workload violations. Repeated violations pause execution.",
    );
  if (view.uncertain)
    alerts.push(
      "A reply was lost. Recover the signed receipt before expiry. Do not resend the operation.",
    );
  if (view.pending)
    alerts.push(
      "Email is awaiting owner approval. Review the exact message in the trusted signing workflow.",
    );
  if (view.grants.some((g) => g.state === "expired"))
    alerts.push("A grant expired. Its binding remains unavailable until the owner renews it.");
  const seen = new Set<string>();
  for (const event of view.releases) {
    const id = `${event.network}/${event.agent}`;
    if (!seen.has(id) && event.kind === "revoked") {
      alerts.push("A recent release was revoked. Check its history before choosing a replacement.");
      break;
    }
    seen.add(id);
  }
  if (view.failed !== "0" || view.rejected !== "0")
    alerts.push(
      "Some peer operations failed or were refused this boot. Check peer permissions and connectivity.",
    );
  return alerts;
}

function Release({ record: r }: { record: ReleaseRecord }) {
  return (
    <details className="agent-release">
      <summary>
        <span>
          {r.network} <code>{r.agent.slice(0, 12)}…</code>
        </span>
        <span>Gen {r.generation}</span>
        <span className={r.kind === "revoked" ? "agent-warning" : ""}>{decisions[r.kind]}</span>
      </summary>
      <dl className="node-fields">
        <div>
          <dt>Agent ID</dt>
          <dd>{r.agent}</dd>
        </div>
        <div>
          <dt>Release SHA-256</dt>
          <dd>{r.digest}</dd>
        </div>
      </dl>
    </details>
  );
}

export function AgentReport({ view }: { view: Data }) {
  const alerts = securityAlerts(view);
  return (
    <div className="agent-records">
      {alerts.length > 0 && (
        <aside aria-label="Security and workflow alerts" className="agent-alerts">
          <h2>Needs attention</h2>
          <ul>
            {alerts.map((text) => (
              <li key={text}>{text}</li>
            ))}
          </ul>
        </aside>
      )}
      <article aria-labelledby="grant-title">
        <h2 id="grant-title">Workflow grants</h2>
        {view.grants.length === 0 ? (
          <p>No owner workflow is enrolled for this boot.</p>
        ) : (
          <>
            <dl className="agent-totals">
              <div>
                <dt>Pending approval</dt>
                <dd>{view.pending}</dd>
              </div>
              <div>
                <dt>Queued</dt>
                <dd>{view.queued}</dd>
              </div>
              <div>
                <dt>Uncertain</dt>
                <dd>{view.uncertain}</dd>
              </div>
              <div>
                <dt>Completed</dt>
                <dd>{view.completed}</dd>
              </div>
            </dl>
            <p>Unexpired requests for this enrollment. Only the owner can approve email.</p>
            <ul className="agent-grants">
              {view.grants.map((g) => (
                <li key={g.binding}>
                  <strong>{labels[g.binding]}</strong>
                  <span className={g.state === "current" ? "agent-positive" : "agent-warning"}>
                    {grantStates[g.state]}
                  </span>
                  <span>
                    {g.state === "expired" ? "Expired" : "Expires"} {expiry(g.expires)}
                  </span>
                </li>
              ))}
            </ul>
          </>
        )}
      </article>
      <article aria-labelledby="agent-history">
        <h2 id="agent-history">
          Release history{" "}
          <span>
            {view.agents} {view.agents === 1 ? "agent" : "agents"}
          </span>
        </h2>
        {view.releases.length ? (
          <>
            <p>
              Recent local decisions, newest first. Includes revoked agents. Check Launch for
              current deployment evidence.
            </p>
            {view.releases.map((r) => (
              <Release
                key={[r.network, r.agent, r.generation, r.kind, r.digest].join("/")}
                record={r}
              />
            ))}
          </>
        ) : (
          <p>No public release decisions recorded on this node.</p>
        )}
      </article>
      <article aria-labelledby="agent-health">
        <h2 id="agent-health">Node security</h2>
        <dl className="agent-health">
          <div>
            <dt>Peer network</dt>
            <dd>
              {view.networkEnabled
                ? `${view.connections} connected · ${view.rejected} rejected · ${view.failed} failed`
                : "Disabled for this boot"}
            </dd>
          </div>
          <div>
            <dt>Paper worker</dt>
            <dd>
              {view.paperEnabled
                ? `${view.strikes} with violations · ${view.quarantined} quarantined`
                : "No worker enabled"}
            </dd>
          </div>
        </dl>
        {view.paperEnabled && (
          <p>
            Counts refer to workload and component pairs in the current worker. Three violations
            within five minutes trigger quarantine.
          </p>
        )}
      </article>
    </div>
  );
}

export function observeAgents(
  client: Client,
  session: Pick<NodeStatus, "profile" | "generation">,
  publish: (view?: ReviewView) => void,
  events: EventTarget,
  visible: () => boolean,
) {
  let clear: (() => void) | undefined;
  const reader = observeRead<ReviewView>(
    client,
    (done) =>
      readOnce<ReviewView>(async () => {
        const result = await client.getNodeReview();
        if (!result.ok)
          return Object.hasOwn(errors, result.error)
            ? result
            : { ok: false, error: "incompatible" };
        if (result.profile !== session.profile || result.generation !== session.generation)
          return { ok: false, error: "stale" };
        return result;
      }, done),
    (view) => {
      clear?.();
      clear = undefined;
      publish(view);
      if (view?.ok) {
        const now = Date.now();
        const limit = view.grants.reduce(
          (until, g) => (g.state === "current" ? Math.min(until, Number(g.expires) * 1000) : until),
          now + 15_000,
        );
        if (limit <= now) {
          publish({ ok: false, error: "stale" });
          return;
        }
        clear = watchEvidence(
          limit,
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
  const [view, setView] = useState<ReviewView>();
  const read = useRef<ReturnType<typeof observeAgents> | undefined>(undefined);
  const { profile, generation } = status;
  useLayoutEffect(() => {
    const observer = observeAgents(
      client,
      { profile, generation },
      setView,
      window,
      () => document.visibilityState === "visible",
    );
    read.current = observer;
    return () => {
      observer.close();
      read.current = undefined;
    };
  }, [client, profile, generation]);
  return (
    <>
      <div className="provider-heading">
        <p>Boot {generation} · Read-only local report</p>
        <button type="button" disabled={!view} onClick={() => read.current?.refresh()}>
          <RefreshCw aria-hidden="true" />
          Refresh
        </button>
      </div>
      {!view ? (
        <p role="status">Checking local records…</p>
      ) : view.ok ? (
        <AgentReport view={view} />
      ) : (
        <p role="alert">{errors[view.error]}</p>
      )}
    </>
  );
}

export function Agents({ client, connection, onCreate }: {
  client: Client;
  connection: Connection;
  onCreate?: (() => void) | undefined;
}) {
  const status = connection.state === "online" ? connection.status : undefined;
  return (
    <section className="agents-page" aria-labelledby="agents-title">
      <div className="agents-heading">
        <h1 id="agents-title">Agents &amp; security</h1>
        {onCreate && <button id="agents-create" type="button" onClick={onCreate}> <Plus aria-hidden="true" /> Create agent</button>}
      </div>
      {status?.state === "ready" ? (
        <Current key={`${status.profile}/${status.generation}`} client={client} status={status} />
      ) : (
        <p role="status">
          {connection.state === "denied"
            ? errors.denied
            : "Waiting for a ready node. Check Overview for connection details."}
        </p>
      )}
    </section>
  );
}
