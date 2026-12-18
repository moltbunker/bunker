import { uint64Text } from "@bunker/schemas";
import { z } from "zod";

export const digest = z
  .string()
  .regex(/^[0-9a-f]{64}$/)
  .refine((value) => value !== "0".repeat(64));
export const positive = uint64Text.refine((value) => value !== "0");
const instant = positive.refine((value) => BigInt(value) <= 253402300799999n);
export const deploymentId = z.string().regex(/^dep-[0-9a-f]{32}$/);

// Mirrors DeploymentSnapshot. Dates stay as decimal strings at the boundary.
// A committed schedule can still be present when its readiness evidence expires.
export const deployment = z
  .strictObject({
    deployment_id: deploymentId,
    plan_sha256: digest,
    revision: positive,
    phase: z.enum(["pending", "cancelled"]),
    ready: z.uint32().max(3),
    retained_remote: z.uint32().max(2),
    launch_state: z.enum(["prepared", "committed"]).optional(),
    release_sha256: digest.optional(),
    selection_sha256: digest.optional(),
    activation_sha256: digest.optional(),
    approval_sha256: digest.optional(),
    valid_until_ms: instant.optional(),
    handover_ms: instant.optional(),
    schedule_expires_ms: instant.optional(),
    clock_error_ms: instant.optional(),
  })
  .refine((d) => {
    const scheduled = d.handover_ms || d.schedule_expires_ms || d.clock_error_ms;
    const noClaims = !d.ready && !d.retained_remote && !d.valid_until_ms;
    if (!d.launch_state) {
      return (
        noClaims &&
        !scheduled &&
        !d.release_sha256 &&
        !d.selection_sha256 &&
        !d.activation_sha256 &&
        !d.approval_sha256
      );
    }
    if (
      d.phase !== "pending" ||
      !d.release_sha256 ||
      !d.selection_sha256 ||
      !d.activation_sha256 ||
      (d.launch_state === "committed") !== Boolean(d.approval_sha256)
    )
      return false;
    const pins = [
      d.plan_sha256,
      d.release_sha256,
      d.selection_sha256,
      d.activation_sha256,
      d.approval_sha256,
    ];
    if (new Set(pins).size !== pins.length) return false;
    if (scheduled) {
      if (!d.handover_ms || !d.schedule_expires_ms || !d.clock_error_ms) return false;
      const skew = BigInt(d.clock_error_ms);
      const handover = BigInt(d.handover_ms);
      if (
        skew > 86_400_000n ||
        BigInt(d.schedule_expires_ms) <= handover + 2n * skew ||
        (d.valid_until_ms && BigInt(d.valid_until_ms) > handover - skew)
      )
        return false;
    }
    return (
      noClaims ||
      (d.ready >= 2 &&
        d.retained_remote === 2 &&
        d.valid_until_ms !== undefined &&
        BigInt(d.valid_until_ms) <= BigInt(Date.now()) + 15_000n)
    );
  })
  .transform((d) => {
    if (d.valid_until_ms && BigInt(d.valid_until_ms) <= BigInt(Date.now())) {
      delete d.valid_until_ms;
      d.ready = 0;
      d.retained_remote = 0;
    }
    return d;
  });
