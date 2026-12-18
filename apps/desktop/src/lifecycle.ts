import type { Connection, NodeStatus } from "@bunker/schemas";
import type { LifecycleAction } from "./control/client";

export function statusLabel(state: Connection): string {
  switch (state.state) {
    case "online": {
      const { state: phase, activeJobs, reservedSlots } = state.status;
      if (reservedSlots === undefined)
        return `Node ${phase} · ${activeJobs} total (jobs + reserved slots)`;
      const jobs = `${activeJobs} ${activeJobs === 1 ? "job" : "jobs"}`;
      const slots = `${reservedSlots} reserved ${reservedSlots === 1 ? "slot" : "slots"}`;
      return `Node ${phase} · ${jobs} · ${slots}`;
    }
    case "local-offline":
      return "Local node offline";
    case "local-starting":
      return "Starting local node";
    case "local-failed":
      return "Start unconfirmed";
    case "connecting":
      return "Connecting";
    case "paused":
      return "Reconnect paused";
    case "unconfigured":
      return "No profile selected";
    case "denied":
      return "Connection refused";
    case "native":
      return "Connector missing";
    case "incompatible":
      return "Incompatible daemon";
    default:
      return "Disconnected";
  }
}

export function allowAction(status: NodeStatus, action: LifecycleAction): boolean {
  if (status.capabilities !== 15) return false;
  switch (action) {
    case "drain":
      return status.state === "ready";
    case "stop":
      return status.state === "draining" && status.activeJobs === 0 && (status.reservedSlots ?? 0) === 0;
  }
}

export function sameTarget(
  expected: NodeStatus,
  current: Connection,
  action: LifecycleAction,
): boolean {
  return (
    current.state === "online" &&
    current.status.profile === expected.profile &&
    current.status.generation === expected.generation &&
    allowAction(current.status, action)
  );
}

export function notice(before: Connection, after: Connection) {
  if (before.state === "online") {
    if (after.state !== "online" && after.state !== "connecting")
      return "Lost connection to the local node.";
    if (
      after.state === "online" &&
      before.status.state !== after.status.state &&
      after.status.state === "draining"
    ) {
      return "The local node is draining. New jobs are paused.";
    }
  } else if (
    before.state !== "connecting" &&
    before.state !== "unconfigured" &&
    after.state === "online"
  ) {
    return "Reconnected to the local node.";
  }
}
