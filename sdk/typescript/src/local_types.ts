import { planDraft, profileName, requestId, uint64Text } from "@bunker/schemas";
import { z } from "zod";
import { type deployment, digest, positive } from "./deployment";

export { deployment, deploymentId } from "./deployment";

export const status = z.strictObject({
  major: z.literal(1),
  profile: profileName,
  generation: positive,
  cursor: uint64Text,
  state: z.enum(["STATE_RECOVERING", "STATE_READY", "STATE_DRAINING", "STATE_DEGRADED"]),
  activeJobs: z.uint32(),
  connectedPeers: z.uint32(),
  capabilities: z.uint32().max(511),
});

// The draft permits an omitted spend ceiling. The normalized CLI response
// must explicitly include every ceiling, including zero.
const normalized = planDraft
  .safeExtend({
    placement: planDraft.shape.placement.extend({
      max_spend_microunits: z.literal("0"),
    }),
  })
  .refine(({ placement: p, service: { limits }, author }) => {
    const bounded = (n: string, max: number) => n !== "0" && BigInt(n) <= max;
    return (
      bounded(limits.input_bytes, 1 << 20) &&
      bounded(limits.reply_bytes, 1 << 20) &&
      bounded(limits.wasm_memory_bytes, 1 << 30) &&
      limits.fuel_per_event !== "0" &&
      bounded(limits.wall_ms, 60_000) &&
      bounded(limits.parallel_events, 64) &&
      bounded(p.desired_instances, 64) &&
      Number(p.local_if_available) <= 1 &&
      Number(p.local_if_available) + Number(p.remote_if_available) ===
        Number(p.desired_instances) &&
      Number(p.remote_storage_copies) <= Number(p.remote_if_available) &&
      bounded(p.minimum_ready, Number(p.desired_instances)) &&
      bounded(p.duration_seconds, 86_400) &&
      bounded(author.max_builds_per_revision, 2)
    );
  });

export const preview = z.strictObject({
  plan_sha256: digest,
  plan: normalized,
});
export const approval = z.strictObject({
  plan_sha256: digest,
  approval_id: digest,
  expires_at_unix: positive,
});
export const deployRequest = z.strictObject({
  id: requestId,
  digest,
  approval: digest,
});
export const acknowledgement = z.strictObject({ request_id: requestId });

const workflowTarget = { id: requestId, generation: positive, operation: digest };
const packet = (max: number) =>
  z.instanceof(Uint8Array).refine((value) => value.byteLength > 0 && value.byteLength <= max);
export const workflowRequest = z.discriminatedUnion("action", [
  z.strictObject({ ...workflowTarget, action: z.literal("submit"), packet: packet(32768) }),
  z.strictObject({ ...workflowTarget, action: z.literal("schedule"), packet: packet(32768) }),
  z.strictObject({ ...workflowTarget, action: z.literal("approve"), packet: packet(4096) }),
  z.strictObject({ ...workflowTarget, action: z.literal("reconcile"), packet: packet(32768) }),
  z.strictObject({ ...workflowTarget, action: z.enum(["dispatch", "status", "cancel"]) }),
]);

const workflowFields = {
  operation: digest,
  binding: z.enum(["model-complete", "email-send", "repository-read"]),
};
export const workflowStatus = z.discriminatedUnion("phase", [
  z.strictObject({
    operation: digest,
    binding: z.literal("email-send"),
    phase: z.literal("pending_approval"),
    reply: z.literal(""),
  }),
  z.strictObject({
    ...workflowFields,
    phase: z.enum(["queued", "uncertain", "cancelled"]),
    reply: z.literal(""),
  }),
  z.strictObject({
    ...workflowFields,
    phase: z.literal("completed"),
    reply: z
      .string()
      .min(2)
      .max(32768)
      .regex(/^[0-9a-f]+$/)
      .refine((value) => value.length % 2 === 0),
  }),
]);

export type WorkflowRequest = z.infer<typeof workflowRequest>;
export type WorkflowStatus = z.infer<typeof workflowStatus>;
export type LocalStatus = z.infer<typeof status>;
export type PlanPreview = z.infer<typeof preview>;
export type PlanApproval = z.infer<typeof approval>;
export type DeployRequest = z.infer<typeof deployRequest>;
export type Deployment = z.infer<typeof deployment>;
export type Cancellation = z.infer<typeof acknowledgement>;
