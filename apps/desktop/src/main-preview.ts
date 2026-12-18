import type { Connection } from "@bunker/schemas";
import { readStatus } from "./access";
import { type PlanPreview, isManifestText } from "./bridge";
import { previewPlan } from "./control/client";

type Caller = Parameters<typeof readStatus>[0];

export function createPreviewHandler(
  profile: string | undefined,
  active: () => Caller["sender"] | undefined,
  snapshot: () => Connection,
) {
  let pending: AbortController | undefined;
  // The daemon retains up to 128 previews across callers for five minutes.
  // Leave room for other callers even if a renderer loops on distinct plans.
  const starts: number[] = [];

  async function handle(event: Caller, ...args: unknown[]): Promise<PlanPreview> {
    try {
      // Capture the original frame. A replacement frame cannot receive an
      // answer even if it navigates back to the same URL.
      const caller = { sender: event.sender, senderFrame: event.senderFrame };
      const current = () => readStatus(caller, [], active(), snapshot());
      const before = current();
      if (args.length !== 1 || !isManifestText(args[0])) return { ok: false, error: "invalid" };
      if (!profile || before.state !== "online" || before.status.state !== "ready") {
        const state = before.state;
        if (
          state === "native" ||
          state === "timeout" ||
          state === "incompatible" ||
          state === "denied"
        )
          return { ok: false, error: state };
        return { ok: false, error: "unavailable" };
      }

      const now = performance.now();
      while (starts[0] !== undefined && now - starts[0] >= 60_000) starts.shift();
      if (pending || starts.length >= 12) return { ok: false, error: "busy" };
      starts.push(now);
      pending = new AbortController();
      try {
        const result = await previewPlan(profile, args[0], before.status, pending.signal);
        const after = current();
        if (
          pending.signal.aborted ||
          after.state !== "online" ||
          after.status.state !== "ready" ||
          before.status.profile !== after.status.profile ||
          before.status.generation !== after.status.generation ||
          (result.ok &&
            (result.profile !== before.status.profile ||
              result.generation !== before.status.generation))
        )
          return { ok: false, error: "stale" };
        return result;
      } finally {
        pending = undefined;
      }
    } catch {
      // IPC errors are observable by the renderer. Never forward a thrown
      // message, input, server detail, credential or local path.
      return { ok: false, error: "denied" };
    }
  }
  return { handle, cancel: () => pending?.abort() };
}
