import { z } from "zod";
import { uint64Text } from "./decimal";

export { uint32Text, uint64Text } from "./decimal";
export { type PlanDraft, planDraft, parsePlanDraft, serializePlanDraft } from "./plan";

export const desktopPlatform = z.enum(["darwin", "linux"]);
export type Platform = z.infer<typeof desktopPlatform>;

export const profileName = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/);
export const requestId = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/);
export const nodeStatus = z.strictObject({
  profile: profileName,
  generation: uint64Text.refine((value) => value !== "0"),
  cursor: uint64Text,
  state: z.enum(["recovering", "ready", "draining", "degraded"]),
  // Without a measured reservation count, legacy activeJobs is the combined total.
  activeJobs: z.uint32(),
  reservedSlots: z.uint32().max(256).optional(),
  localPaper: z.literal(true).optional(),
  connectedPeers: z.uint32(),
  capabilities: z.uint32().min(1).max(511),
}).refine(({ activeJobs, reservedSlots = 0 }) => activeJobs + reservedSlots <= 0xffffffff);
export type NodeStatus = z.infer<typeof nodeStatus>;

export const connection = z.discriminatedUnion("state", [
  z.strictObject({ state: z.literal("online"), status: nodeStatus }),
  z.strictObject({
    state: z.enum([
      "unconfigured",
      "local-offline",
      "local-starting",
      "local-failed",
      "connecting",
      "paused",
      "unavailable",
      "denied",
      "incompatible",
      "timeout",
      "native",
    ]),
  }),
]);
export type Connection = z.infer<typeof connection>;
