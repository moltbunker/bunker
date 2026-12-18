import { fromBinary, toBinary } from "@bufbuild/protobuf";
import { type NodeStatus, nodeStatus } from "@bunker/schemas";
import {
  ActivitySchema,
  type Status,
  StatusSchema,
  Status_State,
} from "./generated/bunker/control/v1/control_pb";

export const controlLimit = 512 * 1024;
// v1 major, profile, two u64 values, state, two u32 gauges and a 9-bit mask.
// Bound hostile unknown fields before Protobuf allocates an entry per tag.
const statusLimit = 2 + (2 + 64) + 2 * 11 + 2 + 2 * 6 + 3;
// Length-delimited status, up to 256 slots and the per-boot local paper flag.
const activityLimit = 2 + statusLimit + 3 + 2;

function stateName(state: Status_State) {
  switch (state) {
    case Status_State.RECOVERING:
      return "recovering";
    case Status_State.READY:
      return "ready";
    case Status_State.DRAINING:
      return "draining";
    case Status_State.DEGRADED:
      return "degraded";
    default:
      throw new Error("Unsupported node state");
  }
}

// Only this JSON-safe projection crosses into the renderer. Legacy snapshots
// have no breakdown. Keep an absent count distinct from a measured zero.
function project(status: Status, expectedProfile: string, reservedSlots?: number): NodeStatus {
  if (status.major !== 1 || status.$unknown?.length) throw new Error("Incompatible status");
  if (status.profile !== expectedProfile) throw new Error("Unexpected profile");
  if (reservedSlots !== undefined && reservedSlots > status.activeJobs) {
    throw new Error("Invalid activity counts");
  }
  return nodeStatus.parse({
    profile: status.profile,
    generation: status.generation.toString(),
    cursor: status.cursor.toString(),
    state: stateName(status.state),
    activeJobs: status.activeJobs - (reservedSlots ?? 0),
    ...(reservedSlots === undefined ? {} : { reservedSlots }),
    connectedPeers: status.connectedPeers,
    capabilities: status.capabilities,
  });
}

// The v1 encoding is deterministic. A second spelling can hide duplicate
// tags, truncated high bits, explicit defaults or non-minimal varints.
function checkCanonical(bytes: Uint8Array, canonical: Uint8Array) {
  if (bytes.length !== canonical.length || !canonical.every((byte, i) => byte === bytes[i])) {
    throw new Error("Noncanonical status");
  }
}

export function decodeStatus(bytes: Uint8Array, expectedProfile: string): NodeStatus {
  if (!bytes.length || bytes.length > statusLimit) throw new Error("Invalid status length");
  const status = fromBinary(StatusSchema, bytes);
  checkCanonical(bytes, toBinary(StatusSchema, status));
  return project(status, expectedProfile);
}

export function decodeActivity(bytes: Uint8Array, expectedProfile: string): NodeStatus {
  if (!bytes.length || bytes.length > activityLimit) throw new Error("Invalid activity length");
  const activity = fromBinary(ActivitySchema, bytes);
  if (!activity.status || activity.$unknown?.length) throw new Error("Incompatible activity");
  checkCanonical(bytes, toBinary(ActivitySchema, activity));
  const result = project(activity.status, expectedProfile, activity.reservedSlots);
  if (!activity.localPaper) return result;
  if (result.capabilities !== 15 || result.state !== "ready") throw new Error("Unexpected paper scope");
  return { ...result, localPaper: true };
}
