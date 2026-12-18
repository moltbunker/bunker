import { ClipboardCheck, FileText, X } from "@bunker/ui/icons";
import type { Connection } from "@bunker/schemas";
import { PlanSummary } from "@bunker/ui";
import { useCallback, useLayoutEffect, useReducer, useRef, useState } from "react";
import { ApprovalRequest, readClock } from "./approval-request";
import sample from "../../../paper-index.yaml?raw";
import {
  type DesktopBridge,
  type PlanPreview,
  type PlanPreviewError,
  manifestLimit,
} from "./bridge";

const reasons: Record<PlanPreviewError, string> = {
  invalid: "The plan is invalid or unsupported. Check its fields and limits.",
  busy: "Preview capacity is full. Wait a moment and retry.",
  unavailable: "The local daemon is unavailable. Reconnect and retry.",
  timeout: "The daemon took too long to respond. Retry the preview.",
  denied: "This desktop session lacks permission to preview the plan.",
  incompatible: "Update the desktop and daemon to compatible versions.",
  native: "The local connector is unavailable. Check your installation.",
  stale: "The preview expired or the node changed. Preview the plan again.",
};

const encoder = new TextEncoder();
type Props = { client: DesktopBridge; connection: Connection };
type Review = { phase: "idle"; result?: PlanPreview } | { phase: "checking" | "waiting" };

// An edit or session change invalidates the response. Only completion of the
// bounded RPC can free the preview slot, even if the draft changes again.
export function updateReview(
  previous: Review,
  action: "start" | "invalidate" | "expire" | PlanPreview,
): Review {
  if (action === "start") return previous.phase === "idle" ? { phase: "checking" } : previous;
  if (action === "invalidate") return { phase: previous.phase === "idle" ? "idle" : "waiting" };
  if (action === "expire")
    return previous.phase === "idle" && previous.result?.ok
      ? { phase: "idle", result: { ok: false, error: "stale" } }
      : previous;
  return previous.phase === "checking" ? { phase: "idle", result: action } : { phase: "idle" };
}

export function PlanReview({ client, connection }: Props) {
  const [{ text, size, tooLong }, setInput] = useState({ text: "", size: 0, tooLong: false });
  const [reviewState, dispatch] = useReducer(updateReview, { phase: "idle" });
  const [start, setStart] = useState<ReturnType<typeof readClock>>();
  const expire = useCallback(() => dispatch("expire"), []);
  const pending = reviewState.phase !== "idle";
  const waiting = reviewState.phase === "waiting";
  const result = reviewState.phase === "idle" ? reviewState.result : undefined;
  const inFlight = useRef(false);
  const current = connection.state === "online" ? connection.status : undefined;
  const session =
    current && current.state === "ready" ? `${current.profile}/${current.generation}` : undefined;
  const previousSession = useRef(session);
  const allowed = Boolean(session && !tooLong && text.trim() && !pending);
  const valid =
    result?.ok &&
    session &&
    result.profile === current?.profile &&
    result.generation === current.generation;
  const error = tooLong
    ? "The edit exceeded 128 KiB and was discarded. Paste a shorter plan."
    : !session
      ? "Plan review needs a ready local node. Check Overview for its status."
      : result && !valid
        ? reasons[result.ok ? "stale" : result.error]
        : undefined;

  // The tray may reconnect to the same daemon between two status polls.
  // Invalidate only the preview and keep the user's unsaved input.
  useLayoutEffect(() => client.onReadInvalidated(() => dispatch("invalidate")), [client]);
  useLayoutEffect(() => {
    if (previousSession.current === session) return;
    previousSession.current = session;
    dispatch("invalidate");
  }, [session]);
  function edit(yaml: string) {
    dispatch("invalidate");
    const bytes = yaml.length > manifestLimit ? manifestLimit + 1 : encoder.encode(yaml).length;
    if (bytes > manifestLimit) {
      setInput((previous) => ({ ...previous, tooLong: true }));
      return;
    }
    setInput({ text: yaml, size: bytes, tooLong: false });
  }
  async function review() {
    // Block a second click even before React commits the disabled button.
    if (!allowed || inFlight.current) return;
    inFlight.current = true;
    setStart(readClock());
    dispatch("start");
    try {
      dispatch(await client.previewPlan(text));
    } catch {
      dispatch({ ok: false, error: "unavailable" });
    } finally {
      inFlight.current = false;
    }
  }

  return (
    <section className="plan-page" aria-labelledby="plan-title">
      <h1 id="plan-title">Plan review</h1>
      <p className="plan-subtitle">
        Preview public YAML on this Mac. Nothing is signed, built or deployed.
      </p>
      <div className="plan-columns">
        <article className="plan-editor">
          <div className="plan-heading">
            <label htmlFor="plan-source">Manifest</label>
            <button
              id="sample-plan"
              type="button"
              className="quiet plan-link"
              onClick={() => edit(text ? "" : sample)}
            >
              {text ? <X aria-hidden="true" /> : <FileText aria-hidden="true" />}
              {text ? "Clear" : "Load example"}
            </button>
          </div>
          <textarea
            id="plan-source"
            spellCheck={false}
            autoCorrect="off"
            autoComplete="off"
            autoCapitalize="off"
            value={text}
            onChange={(event) => edit(event.currentTarget.value)}
            placeholder="Paste a public deployment plan or load the paper-index example."
            aria-describedby={error ? "plan-hint plan-error" : "plan-hint"}
            aria-invalid={Boolean(tooLong || (result && !result.ok && result.error === "invalid"))}
          />
          <div className="plan-controls">
            <span id="plan-hint">{size.toLocaleString("en-US")} bytes · 128 KiB max</span>
            <button
              id="review-plan"
              className="primary"
              onClick={review}
              disabled={!allowed && !pending}
              aria-disabled={!allowed}
              aria-busy={pending}
              type="button"
            >
              <ClipboardCheck aria-hidden="true" />
              {waiting ? "Finishing…" : pending ? "Checking…" : "Preview plan"}
            </button>
          </div>
          {error && (
            <p id="plan-error" role="alert">
              {error}
            </p>
          )}
          <span role="status" className="sr-only">
            {waiting
              ? "Waiting for the previous preview to finish. Preview the current draft when ready."
              : pending
                ? "Checking plan"
                : valid
                  ? "Plan validated. Review the effective plan."
                  : ""}
          </span>
        </article>
        <article className="plan-output" aria-label="Effective plan" aria-busy={pending}>
          <PlanSummary value={valid && result?.ok ? result : undefined} />
          {valid && result?.ok && start && (
            <ApprovalRequest preview={result} start={start} expire={expire} />
          )}
        </article>
      </div>
    </section>
  );
}
