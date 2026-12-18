import type { AvailabilityView } from "./bridge";

type Report = Extract<AvailabilityView, { ok: true }>;
const windows = {
  eligible: "Within schedule",
  before_start: "Awaiting start",
  cutoff: "Safety cutoff reached",
  expired: "Lease expired",
  clock_lost: "Clock uncertain",
};
const stages = {
  fetching: "Fetching a copy",
  waiting_sources: "Waiting for sources",
  waiting_capacity: "Waiting for capacity",
  retained: "Copy retained",
  published: "Route published",
  unavailable: "Unavailable",
};
const outcomes = {
  answered: "Answered",
  missing: "Document missing",
  unavailable: "Unavailable",
  canceled: "Canceled",
  deadline: "Timed out",
  denied: "Denied",
};

function utc(ms: number) {
  if (!ms) return "Unknown";
  const iso = new Date(ms).toISOString();
  return <time dateTime={iso}>{iso.slice(0, -1).replace("T", " ")} UTC</time>;
}

function group(letters: string) {
  return letters.split("").join(" · ") || "None";
}

function Observation({ view }: { view: Report }) {
  if (view.role === "standby")
    return (
      <section>
        <span className="launch-label">Standby D</span>
        <h2 id="replica-result">{stages[view.stage]}</h2>
        <dl>
          <div>
            <dt>Copy verified</dt>
            <dd>{view.verifiedMS ? utc(view.verifiedMS) : "No verification"}</dd>
          </div>
          <div>
            <dt>Sources tried</dt>
            <dd>{group(view.sources)}</dd>
          </div>
        </dl>
        {view.exhausted && <p>All attempted sources failed. Check source availability.</p>}
        {view.stage === "waiting_capacity" && <p>Check available slots on this Mac.</p>}
        {view.stage === "published" && <p>Use a reader to confirm a request reached D.</p>}
      </section>
    );
  const { last } = view;
  return (
    <section>
      <span className="launch-label">Last public query</span>
      <h2 id="replica-result">{last ? outcomes[last.outcome] : "No query this boot"}</h2>
      <dl>
        {last && (
          <>
            <div>
              <dt>Completed</dt>
              <dd>{utc(last.completedMS)}</dd>
            </div>
            <div>
              <dt>Responder</dt>
              <dd>{last.responder || "None"}</dd>
            </div>
            <div>
              <dt>Providers queried</dt>
              <dd>{group(last.queries)}</dd>
            </div>
            <div>
              <dt>Directory reply</dt>
              <dd>{last.directory || "None"}</dd>
            </div>
            <div>
              <dt>Lookups attempted</dt>
              <dd>{group(last.lookups)}</dd>
            </div>
          </>
        )}
        <div>
          <dt>Invited providers</dt>
          <dd>{group(view.seeds)}</dd>
        </div>
      </dl>
    </section>
  );
}

export function AvailabilityRecord({ view }: { view: Report }) {
  return (
    <article id="replica-report" aria-label="Local availability" aria-live="polite">
      <div className="replica-summary">
        <section>
          <span className="launch-label">Lease at observation</span>
          <h2>{windows[view.window]}</h2>
          <dl>
            <div>
              <dt>Eligible providers</dt>
              <dd id="eligible-members">{group(view.eligible)}</dd>
            </div>
            {view.role === "reader" && (
              <div>
                <dt>Eligible invitations</dt>
                <dd>{group(view.eligibleSeeds)}</dd>
              </div>
            )}
            {view.handoverMS > 0 && (
              <div>
                <dt>A to D handover</dt>
                <dd>{utc(view.handoverMS)}</dd>
              </div>
            )}
            <div>
              <dt>Safety cutoff</dt>
              <dd>{utc(view.cutoffMS)}</dd>
            </div>
            <div>
              <dt>Lease ends</dt>
              <dd>{utc(view.expiresMS)}</dd>
            </div>
          </dl>
          {view.window === "clock_lost" && (
            <p>Check this Mac’s clock before relying on its schedule.</p>
          )}
        </section>
        <Observation view={view} />
      </div>
      {view.role === "reader" && (view.quarantined || view.deferred) && (
        <div className="replica-summary reader-routes">
          {view.quarantined && (
            <section>
              <h2>Quarantined <span>{group(view.quarantined)}</span></h2>
              <p>
                This reader verified conflicting signed lease receipts. It skips these providers
                for this activation, even within their scheduled hours.
              </p>
            </section>
          )}
          {view.deferred && (
            <section>
              <h2>Deferred <span>{group(view.deferred)}</span></h2>
              <p>
                A local connection check failed. This reader temporarily tries these providers last
                when their schedule allows.
              </p>
            </section>
          )}
        </div>
      )}
      <div id="launch-identifiers">
        <h2>Public identifiers</h2>
        <dl className="node-fields">
          <div>
            <dt>Release SHA-256</dt>
            <dd>
              <code>{view.release}</code>
            </dd>
          </div>
          <div>
            <dt>Activation SHA-256</dt>
            <dd>
              <code>{view.activation}</code>
            </dd>
          </div>
        </dl>
      </div>
    </article>
  );
}
