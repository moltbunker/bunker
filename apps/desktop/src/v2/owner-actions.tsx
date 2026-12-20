import { useEffect, useRef, useState, type ReactNode } from "react";
import { privateReply, type PrivateCall, type PrivateReport, type PrivateRequest, type PrivateResult } from "../private-bridge";
import { St } from "./kit";
import type { View } from "./view";

type Failure = Extract<PrivateResult, { ok: false }>["error"];
const problems: Record<Failure, string> = {
  busy: "Finish the open request first.",
  denied: "The request was refused. Check the selected vault and device.",
  cancelled: "Review cancelled.",
  stale: "The node changed. Check your profile before trying again.",
  unavailable: "Start the local node and check that the signer is installed on this Mac.",
  failed: "The signer couldn’t confirm this request. Check the vault and try again.",
  timeout: "The review timed out. Check what finished before trying again.",
};

// Starting a local daemon and authorizing the vault both require a click.
// The next status update reveals the signer. Never queue a private action.
export function ownerNodeStart(view: View | undefined) {
  const bridge = view?.bridge;
  const state = view?.connection.state;
  if (!bridge?.privateAction || !bridge.startNode || (state !== "local-offline" && state !== "local-failed")) return;
  const start = bridge.startNode;
  return () => start.call(bridge);
}

// Invoke directly from a marked button. Signing, word entry and choosing
// private files are native. Keep only the public result for this screen.
export function useOwnerAction(call: PrivateCall | undefined, request: PrivateRequest) {
  const active = useRef(false);
  const mounted = useRef(true);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<Failure>();
  const [report, setReport] = useState<PrivateReport>();
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function submit() {
    if (!call || active.current || !mounted.current) return;
    active.current = true;
    setPending(true);
    setError(undefined);
    setReport(undefined);
    try {
      const result = privateReply(request.action, await call(request));
      if (!mounted.current) return;
      if (!result.ok) {
        setError(result.error);
        return;
      }
      setReport(result.report);
      return result.report;
    } catch {
      if (mounted.current) setError("unavailable");
    } finally {
      active.current = false;
      if (mounted.current) setPending(false);
    }
  }

  return { request, pending, report, error, submit };
}

type Decision = ReturnType<typeof useOwnerAction>;

export function OwnerButton({ decision, children, kind = "", disabled = false, done }: {
  decision: Decision;
  children: ReactNode;
  kind?: "" | "big" | "go" | "go big";
  disabled?: boolean;
  done?: () => void;
}) {
  return (
    <button type="button" className={`btn ${kind}`.trim()} data-bunker-private={decision.request.action}
      data-bunker-owner={decision.request.owner} disabled={disabled || decision.pending}
      onClick={async () => { if (!disabled && await decision.submit()) done?.(); }}>
      {children}
    </button>
  );
}

export function OwnerStatus({ decision, success, failure, mismatch, waiting = "Continue in the signer’s terminal." }: {
  decision: Decision;
  success: string;
  failure?: string;
  mismatch?: string | undefined;
  waiting?: string;
}) {
  const { pending, report, error } = decision;
  return (
    <div role="status" className="owner-result">
      {pending ? <St kind="wait" label={waiting} />
        : report ? <St kind={mismatch ? "stop" : "live"} label={mismatch ?? success} />
        : error && <St kind={error === "cancelled" ? "off" : "stop"} label={error === "failed" && failure ? failure : problems[error]} />}
    </div>
  );
}
