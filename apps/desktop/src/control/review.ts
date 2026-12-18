import { fromBinary, toBinary } from "@bufbuild/protobuf";
import { profileName } from "@bunker/schemas";
import type { GrantRecord, ReleaseRecord, ReviewView } from "../bridge";
import { Control, NodeReviewSchema } from "../generated/bunker/control/v1/control_pb";
import { ControlError } from "./endpoint";

export const reviewMethod = `/${Control.typeName}/${Control.method.getNodeReview.name}`;
export const maxReviewReply = 4096;

function pin(value: Uint8Array) {
  if (value.length !== 32 || !value.some(Boolean)) throw new ControlError("incompatible");
  return Buffer.from(value).toString("hex");
}
function positive(value: bigint) {
  if (value < 1n || value > 0x7fffffffffffffffn) throw new ControlError("incompatible");
  return String(value);
}

export function decodeReview(
  raw: Buffer,
  profile: string,
  generation: bigint,
): Extract<ReviewView, { ok: true }> {
  try {
    if (!raw.length || raw.length > maxReviewReply) throw new ControlError("incompatible");
    const s = fromBinary(NodeReviewSchema, raw, { readUnknownFields: false });
    const requests = s.pending + s.queued + s.uncertain + s.completed;
    if (
      !raw.equals(toBinary(NodeReviewSchema, s)) ||
      !profileName.safeParse(s.profile).success ||
      s.profile !== profile ||
      !generation ||
      s.generation !== generation ||
      (!s.networkEnabled && (s.connections || s.rejected || s.failed)) ||
      (!s.paperEnabled && (s.strikes || s.quarantined)) ||
      s.strikes + s.quarantined > 256 ||
      s.releases.length > 16 ||
      !!s.agents !== !!s.releases.length ||
      s.grants.length > 3 ||
      requests > 256 ||
      (requests > 0 && !s.grants.length)
    )
      throw new ControlError("incompatible");
    const releases = s.releases.map<ReleaseRecord>(
      ({ network, agent, generation, digest, kind }) => {
        if (
          !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/.test(network) ||
          (kind !== "approved" && kind !== "revoked" && kind !== "imported" && kind !== "activated")
        )
          throw new ControlError("incompatible");
        return {
          network,
          agent: pin(agent),
          generation: positive(generation),
          digest: pin(digest),
          kind,
        };
      },
    );
    const grants = s.grants.map<GrantRecord>(({ binding, state, expires }) => {
      if (
        (binding !== "email-send" &&
          binding !== "model-complete" &&
          binding !== "repository-read") ||
        (state !== "expired" && state !== "future" && state !== "current")
      )
        throw new ControlError("incompatible");
      return { binding, state, expires: positive(expires) };
    });
    if (
      (requests > 0 && !grants.some((g) => g.state === "current")) ||
      (s.pending > 0 && !grants.some((g) => g.binding === "email-send" && g.state === "current")) ||
      new Set(releases.map((r) => `${r.network}/${r.agent}`)).size > s.agents ||
      new Set(grants.map((g) => g.binding)).size !== grants.length
    )
      throw new ControlError("incompatible");
    return {
      ok: true,
      profile,
      generation: String(generation),
      networkEnabled: s.networkEnabled,
      connections: s.connections,
      rejected: String(s.rejected),
      failed: String(s.failed),
      paperEnabled: s.paperEnabled,
      strikes: s.strikes,
      quarantined: s.quarantined,
      agents: s.agents,
      releases,
      grants,
      pending: s.pending,
      queued: s.queued,
      uncertain: s.uncertain,
      completed: s.completed,
    };
  } catch {
    throw new ControlError("incompatible");
  }
}
