import { ClipboardCheck } from "@bunker/ui/icons";
import { serializePlanDraft } from "@bunker/schemas";
import { useLayoutEffect, useState } from "react";
import type { PlanPreview } from "./bridge";
import "./approval-request.css";

type Preview = Extract<PlanPreview, { ok: true }>;
type Reading = { wall: number; elapsed: number };
export const readClock = (): Reading => ({ wall: Date.now(), elapsed: performance.now() });

// Start before the Plan RPC. Rounding down to seconds keeps the proposed
// signing deadline inside the daemon's five-minute preview window.
export function approvalExpiry(start: Reading, now: Reading) {
  const end = Math.floor(start.wall / 1000) + 300;
  const age = now.elapsed - start.elapsed;
  if (
    Number.isSafeInteger(end) &&
    start.wall > 0 &&
    now.wall >= start.wall &&
    now.wall < end * 1000 &&
    age >= 0 &&
    age < end * 1000 - start.wall
  )
    return end;
}

export function signingFields(preview: Preview, expires: number) {
  return {
    form: serializePlanDraft(preview.plan),
    arguments: [preview.plan.network.alias, preview.plan_sha256, String(expires)].join(" "),
  };
}

export function ApprovalRequest({
  preview,
  start,
  expire,
}: {
  preview: Preview;
  start: Reading;
  expire: () => void;
}) {
  const [expires, setExpires] = useState<number>();
  const check = () => approvalExpiry(start, readClock());
  useLayoutEffect(() => {
    const recheck = () => {
      if (!approvalExpiry(start, readClock())) expire();
    };
    recheck();
    const timer = window.setInterval(recheck, 1000);
    window.addEventListener("focus", recheck);
    document.addEventListener("visibilitychange", recheck);
    return () => {
      clearInterval(timer);
      window.removeEventListener("focus", recheck);
      document.removeEventListener("visibilitychange", recheck);
    };
  }, [start, expire]);

  const fields = expires && signingFields(preview, expires);
  return (
    <div
      className="approval-request"
      onCopy={(event) => {
        if (check() !== expires) {
          event.preventDefault();
          expire();
        }
      }}
    >
      <button
        id="prepare-approval"
        className="quiet plan-link"
        type="button"
        aria-expanded={Boolean(fields)}
        onClick={() => {
          const end = check();
          if (!end) expire();
          else setExpires(expires ? undefined : end);
        }}
      >
        <ClipboardCheck aria-hidden="true" />
        {fields ? "Hide approval request" : "Prepare approval request"}
      </button>
      {expires && fields && (
        <div className="approval-fields">
          <p role="status">
            Unsigned · Expires{" "}
            <time dateTime={new Date(expires * 1000).toISOString()}>
              {new Date(expires * 1000).toLocaleTimeString()}
            </time>
          </p>
          <label htmlFor="approval-form">1. Verify the public plan</label>
          <p>
            On the owner device, use this JSON with <code>bunker validate --form</code>. Compare the
            network, limits and plan digest before signing.
          </p>
          <textarea
            id="approval-form"
            rows={3}
            spellCheck={false}
            readOnly
            value={fields.form}
            onFocus={(event) => event.currentTarget.select()}
          />
          <label htmlFor="approval-arguments">2. Request the owner’s signature</label>
          <p>
            Use the network, SHA-256 and Unix expiry below as the last three arguments to{" "}
            <code>bunker-authority approve-plan</code>. Keep the vault and passphrase on the owner
            device.
          </p>
          <textarea
            id="approval-arguments"
            rows={3}
            spellCheck={false}
            readOnly
            value={fields.arguments}
            onFocus={(event) => event.currentTarget.select()}
          />
          <p>
            Register the signed approval with <code>bunker approve</code> and the original YAML.
            This approval covers the plan only. The built component needs separate release approval.
          </p>
        </div>
      )}
    </div>
  );
}
