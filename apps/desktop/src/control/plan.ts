import { fromBinary, toBinary } from "@bufbuild/protobuf";
import { type PlanDraft, parsePlanDraft } from "@bunker/schemas";
import { manifestLimit } from "../bridge";
import { Control, PlanResponseSchema } from "../generated/bunker/control/v1/control_pb";
import { ControlError } from "./endpoint";

export const planMethod = `/${Control.typeName}/${Control.method.plan.name}`;
// Two field tags, two length prefixes (1 and at most 3 bytes) and SHA-256.
export const maxPlanReply = manifestLimit + 38;

export class PlanError extends Error {
  constructor(readonly state: "invalid" | "busy" | "stale") {
    super(state);
  }
}

// Reject an impossible v1 projection before displaying limits. The daemon
// remains the authority for canonical CBOR, digest calculation and admission.
function normalized(p: PlanDraft) {
  const { limits } = p.service;
  const place = p.placement;
  const bounded = (value: string, maximum: number) => value !== "0" && BigInt(value) <= maximum;
  return (
    bounded(limits.input_bytes, 1 << 20) &&
    bounded(limits.reply_bytes, 1 << 20) &&
    bounded(limits.wasm_memory_bytes, 1 << 30) &&
    limits.fuel_per_event !== "0" &&
    bounded(limits.wall_ms, 60_000) &&
    bounded(limits.parallel_events, 64) &&
    place.max_spend_microunits === "0" &&
    bounded(place.desired_instances, 64) &&
    BigInt(place.local_if_available) <= 1n &&
    BigInt(place.local_if_available) + BigInt(place.remote_if_available) ===
      BigInt(place.desired_instances) &&
    BigInt(place.remote_storage_copies) <= BigInt(place.remote_if_available) &&
    bounded(place.minimum_ready, Number(place.desired_instances)) &&
    bounded(place.duration_seconds, 86_400) &&
    bounded(p.author.max_builds_per_revision, 2)
  );
}

export function decodePlan(bytes: Buffer) {
  try {
    if (!bytes.length || bytes.length > maxPlanReply) throw new ControlError("incompatible");
    const reply = fromBinary(PlanResponseSchema, bytes, { readUnknownFields: false });
    if (
      reply.planSha256.length !== 32 ||
      !reply.planSha256.some(Boolean) ||
      !reply.normalizedJson.length ||
      reply.normalizedJson.length > manifestLimit ||
      !bytes.equals(toBinary(PlanResponseSchema, reply))
    )
      throw new ControlError("incompatible");
    const json = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      reply.normalizedJson,
    );
    const plan = parsePlanDraft(json);
    if (!normalized(plan)) throw new ControlError("incompatible");
    return { plan_sha256: Buffer.from(reply.planSha256).toString("hex"), plan };
  } catch {
    throw new ControlError("incompatible");
  }
}
