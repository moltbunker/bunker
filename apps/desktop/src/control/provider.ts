import { fromBinary, toBinary } from "@bufbuild/protobuf";
import { profileName } from "@bunker/schemas";
import { type ProviderView, providerReasons } from "../bridge";
import { Control, ProviderStatusSchema } from "../generated/bunker/control/v1/control_pb";
import { ControlError } from "./endpoint";

export const providerMethod = `/${Control.typeName}/${Control.method.getProviderStatus.name}`;
export const providerControlMethod = `/${Control.typeName}/${Control.method.providerControl.name}`;
export const maxProviderReply = 512;

type Snapshot = Extract<ProviderView, { ok: true }>;

// Check the exact boot and every scheduler dimension before narrowing uint64
// to the renderer's safe integer range. The sample never authorizes a job.
export function decodeProvider(raw: Buffer, profile: string, generation: bigint): Snapshot {
  try {
    if (!raw.length || raw.length > maxProviderReply) throw new ControlError("incompatible");
    const s = fromBinary(ProviderStatusSchema, raw, { readUnknownFields: false });
    const reason = providerReasons.find((value) => s.reason === value);
    if (
      !raw.equals(toBinary(ProviderStatusSchema, s)) ||
      !reason ||
      !profileName.safeParse(s.profile).success ||
      s.profile !== profile ||
      !generation ||
      s.generation !== generation ||
      s.maxJobs > 256 ||
      s.memoryBytes > 1n << 40n ||
      s.storageBytes > 1n << 50n ||
      s.trafficBytesPerSecond > 1n << 40n ||
      s.heldJobs > s.maxJobs ||
      s.heldMemoryBytes > s.memoryBytes ||
      s.heldStorageBytes > s.storageBytes ||
      s.heldTrafficBytesPerSecond > s.trafficBytesPerSecond ||
      (s.heldJobs === 0 &&
        (s.heldMemoryBytes || s.heldStorageBytes || s.heldTrafficBytesPerSecond)) ||
      s.heldMemoryBytes < BigInt(s.heldJobs) ||
      (reason !== "draining" && (reason === "disabled") !== (!s.maxJobs || !s.memoryBytes)) ||
      (reason === "ready" && (s.heldJobs >= s.maxJobs || s.heldMemoryBytes >= s.memoryBytes))
    )
      throw new ControlError("incompatible");
    return {
      ok: true,
      profile,
      generation: String(generation),
      reason,
      maxJobs: s.maxJobs,
      memoryBytes: Number(s.memoryBytes),
      storageBytes: Number(s.storageBytes),
      trafficBytesPerSecond: Number(s.trafficBytesPerSecond),
      heldJobs: s.heldJobs,
      heldMemoryBytes: Number(s.heldMemoryBytes),
      heldStorageBytes: Number(s.heldStorageBytes),
      heldTrafficBytesPerSecond: Number(s.heldTrafficBytesPerSecond),
    };
  } catch {
    throw new ControlError("incompatible");
  }
}
