import type { Connection } from "@bunker/schemas";
import { readStatus } from "./access";
import {
  type AvailabilityView,
  type LaunchView,
  type ProviderView,
  type ReviewView,
  isAvailabilityRole,
} from "./bridge";
import { getAvailability, getLaunch, getProviderStatus, getNodeReview } from "./control/client";

type Caller = Parameters<typeof readStatus>[0];

export function createLaunchHandler(
  profile: string | undefined,
  active: () => Caller["sender"] | undefined,
  snapshot: () => Connection,
  method: "launch" | "availability" | "provider" | "review" = "launch",
) {
  let pending: AbortController | undefined;
  const starts: number[] = [];

  async function handle(
    event: Caller,
    ...args: unknown[]
  ): Promise<LaunchView | AvailabilityView | ProviderView | ReviewView> {
    try {
      // Capture the original document before awaiting the authenticated RPC.
      const caller = { sender: event.sender, senderFrame: event.senderFrame };
      const current = () => readStatus(caller, [], active(), snapshot());
      const before = current();
      const role = args[0];
      if (method === "availability" ? args.length !== 1 || !isAvailabilityRole(role) : args.length)
        return { ok: false, error: "invalid" };
      if (
        !profile ||
        before.state !== "online" ||
        (before.status.state !== "ready" &&
          !(method === "provider" && before.status.state === "draining"))
      ) {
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
      const started = Date.now();
      pending = new AbortController();
      try {
        const result =
          method === "review"
            ? await getNodeReview(profile, before.status, pending.signal)
            : method === "provider"
              ? await getProviderStatus(profile, before.status, pending.signal)
              : method === "availability" && isAvailabilityRole(role)
                ? await getAvailability(profile, before.status, pending.signal, role)
                : await getLaunch(profile, before.status, pending.signal);
        const after = current();
        const received = Date.now();
        if (
          pending.signal.aborted ||
          received < started ||
          after.state !== "online" ||
          after.status.state !== before.status.state ||
          before.status.profile !== after.status.profile ||
          before.status.generation !== after.status.generation ||
          (result.ok &&
            (result.profile !== before.status.profile ||
              result.generation !== before.status.generation))
        )
          return { ok: false, error: "stale" };
        if (
          result.ok &&
          "validUntilMS" in result &&
          result.validUntilMS !== undefined &&
          received >= result.validUntilMS
        ) {
          const { validUntilMS, ...decision } = result;
          return { ...decision, ready: 0, retained: 0 };
        }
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
