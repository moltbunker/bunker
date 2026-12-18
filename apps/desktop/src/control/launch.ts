import { fromBinary, toBinary } from "@bufbuild/protobuf";
import { type LaunchView, validLaunchSchedule } from "../bridge";
import { Control, LaunchSnapshotSchema } from "../generated/bunker/control/v1/control_pb";
import { ControlError } from "./endpoint";

export const launchMethod = `/${Control.typeName}/${Control.method.getLaunchSnapshot.name}`;
export const maxLaunchReply = 512;

// Keep the verified local decision separate from its short-lived evidence.
// The daemon checks the journal and signatures. Mirror rpc.DeploymentSnapshot
// here before any field crosses IPC, including when claims expired in transit.
export function decodeLaunch(
  bytes: Buffer,
  profile: string,
  generation: bigint,
  requestId: string,
  now = Date.now(),
): Extract<LaunchView, { ok: true }> {
  try {
    if (!bytes.length || bytes.length > maxLaunchReply) throw new ControlError("incompatible");
    const reply = fromBinary(LaunchSnapshotSchema, bytes, { readUnknownFields: false });
    const d = reply.deployment;
    if (
      !bytes.equals(toBinary(LaunchSnapshotSchema, reply)) ||
      !generation ||
      reply.generation !== generation ||
      !/^[0-9a-f]{32}$/.test(requestId) ||
      reply.requestId !== requestId ||
      !d ||
      !/^dep-[0-9a-f]{32}$/.test(d.deploymentId) ||
      d.phase !== "pending" ||
      !d.revision
    )
      throw new ControlError("incompatible");

    const seen = new Set<string>();
    function pin(raw?: Uint8Array) {
      if (raw?.length !== 32 || !raw.some(Boolean)) throw new ControlError("incompatible");
      const digest = Buffer.from(raw).toString("hex");
      if (seen.has(digest)) throw new ControlError("incompatible");
      seen.add(digest);
      return digest;
    }

    const result = {
      ok: true,
      profile,
      generation: String(generation),
      deployment: d.deploymentId,
      plan: pin(d.planSha256),
      ready: 0,
      retained: 0,
    } as const;
    const noClaims = d.ready === 0 && d.retainedRemote === 0 && d.validUntilMs === 0n;
    const schedule =
      d.handoverMs === 0n && d.scheduleExpiresMs === 0n && d.clockErrorMs === 0n
        ? undefined
        : {
            handoverMS: String(d.handoverMs),
            scheduleExpiresMS: String(d.scheduleExpiresMs),
            clockErrorMS: String(d.clockErrorMs),
          };
    if (d.releaseSha256 === undefined) {
      if (
        schedule !== undefined ||
        d.selectionSha256 !== undefined ||
        d.activationSha256 !== undefined ||
        d.approvalSha256 !== undefined ||
        !noClaims
      )
        throw new ControlError("incompatible");
      return { ...result, state: "pending" };
    }
    if (schedule && !validLaunchSchedule(schedule, d.validUntilMs))
      throw new ControlError("incompatible");
    const decision = {
      ...result,
      ...(schedule && { schedule }),
      release: pin(d.releaseSha256),
      selection: pin(d.selectionSha256),
      activation: pin(d.activationSha256),
      ...(d.approvalSha256 === undefined
        ? { state: "prepared" as const }
        : { state: "committed" as const, approval: pin(d.approvalSha256) }),
    };
    if (noClaims) return decision;
    if (
      d.ready < 2 ||
      d.ready > 3 ||
      d.retainedRemote !== 2 ||
      d.validUntilMs <= 0n ||
      d.validUntilMs > BigInt(now) + 15_000n
    )
      throw new ControlError("incompatible");
    if (d.validUntilMs <= BigInt(now)) return decision;
    return {
      ...decision,
      ready: d.ready,
      retained: d.retainedRemote,
      validUntilMS: Number(d.validUntilMs),
    };
  } catch {
    throw new ControlError("incompatible");
  }
}
