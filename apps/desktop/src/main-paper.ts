import type { Connection } from "@bunker/schemas";
import { readStatus } from "./access";
import { type LocalPaperResult, validLocalPaperInput } from "./bridge";
import { queryLocalPaper } from "./control/client";

type Caller = Parameters<typeof readStatus>[0];

export function createLocalPaperHandler(
  profile: string | undefined,
  active: () => Caller["sender"] | undefined,
  snapshot: () => Connection,
) {
  let pending: AbortController | undefined;
  const starts: number[] = [];
  async function handle(event: Caller, ...args: unknown[]): Promise<LocalPaperResult> {
    try {
      const caller = { sender: event.sender, senderFrame: event.senderFrame };
      const current = () => readStatus(caller, [], active(), snapshot());
      const before = current();
      const [route, value] = args;
      if (args.length !== 2 || (route !== "search" && route !== "document") ||
        typeof value !== "string" || !validLocalPaperInput(route, value))
        return { ok: false, error: "invalid" };
      if (!profile || before.state !== "online" || !before.status.localPaper ||
        before.status.state !== "ready") return { ok: false, error: "denied" };
      const now = performance.now();
      while (starts[0] !== undefined && now - starts[0] >= 60000) starts.shift();
      if (pending || starts.length >= 30) return { ok: false, error: "busy" };
      starts.push(now);
      const controller = new AbortController();
      pending = controller;
      try {
        const result = await queryLocalPaper(profile, before.status, controller.signal, route, value);
        const after = current();
        if (controller.signal.aborted || after.state !== "online" || !after.status.localPaper ||
          after.status.state !== "ready" || after.status.profile !== before.status.profile ||
          after.status.generation !== before.status.generation ||
          (result.ok && (result.profile !== after.status.profile ||
            result.generation !== after.status.generation || result.route !== route)))
          return { ok: false, error: "stale" };
        return result;
      } finally {
        pending = undefined;
      }
    } catch {
      return { ok: false, error: "denied" };
    }
  }
  return { handle, cancel: () => pending?.abort() };
}
