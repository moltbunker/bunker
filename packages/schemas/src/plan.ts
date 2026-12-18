import { z } from "zod";
import { uint32Text, uint64Text } from "./decimal";

const maxBytes = 128 * 1024;
const label = z.string().regex(/^[a-z][a-z0-9-]{0,62}$/);
const text = z
  .string()
  .min(1)
  .max(256)
  .refine(
    (value) =>
      !/[\uFFFD\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value) &&
      new TextEncoder().encode(value).length <= 256,
  );
const source = text.refine(
  (value) =>
    value.startsWith("./") &&
    !/[\\:]/.test(value) &&
    value
      .slice(2)
      .split("/")
      .every((part) => part && part !== "." && part !== ".."),
);
const unique = (values: string[]) => new Set(values).size === values.length;

// This is a draft for the current public, stateless profile. It does not grant
// authority. Go alone evaluates resource ceilings, placement and policy, resolves
// the source and computes the normalized plan digest.
export const planDraft = z
  .strictObject({
    api: z.literal("moltbunker/v1alpha1"),
    name: label,
    interface: z.literal("moltbunker:runtime/agent@0.1.0"),
    build: z.strictObject({
      source,
      recipe: z.literal("rust-component-v1"),
      visibility: z.literal("public"),
      artifact: z.literal("wasm-component"),
      required_checks: z.tuple([
        z.literal("interface"),
        z.literal("imports"),
        z.literal("resource-limits"),
        z.literal("fixture-queries"),
        z.literal("secret-scan"),
      ]),
    }),
    network: z.strictObject({
      alias: label,
      membership: z.literal("open-read"),
      protocol: text,
      public_routes: z.array(label).min(1).max(64).refine(unique),
      https: z.literal("disabled"),
    }),
    service: z.strictObject({
      role: z.literal("stateless"),
      input: z.literal("public-index-v1"),
      capabilities: z.tuple([]),
      limits: z.strictObject({
        input_bytes: uint32Text,
        state_bytes: z.literal("0"),
        reply_bytes: uint32Text,
        effects_per_event: z.literal("0"),
        wasm_memory_bytes: uint64Text,
        fuel_per_event: uint64Text,
        wall_ms: uint32Text,
        parallel_events: uint32Text,
      }),
    }),
    placement: z.strictObject({
      desired_instances: uint32Text,
      local_if_available: uint32Text,
      remote_if_available: uint32Text,
      minimum_ready: uint32Text,
      remote_storage_copies: uint32Text,
      provider_class: z.literal("interruptible"),
      duration_seconds: uint64Text,
      max_spend_microunits: z.literal("0").optional(),
    }),
    offline: z.strictObject({
      public_queries: z.literal("serve-pinned-release"),
      private_submissions: z.literal("queue-ciphertext"),
      private_processing: z.literal("wait-for-owner"),
      privileged_changes: z.literal("wait-for-owner"),
      after_expiry: z.literal("stop-serving"),
    }),
    author: z.strictObject({
      policy: label,
      requestable_effects: z
        .array(z.enum(["build", "propose-release", "start-service"]))
        .max(3)
        .refine(unique),
      publish_target: text,
      max_builds_per_revision: uint32Text,
      approval: z.literal("delegated-within-policy"),
      changes_requiring_new_grant: z.tuple([
        z.literal("new-capability"),
        z.literal("new-destination"),
        z.literal("new-data-class"),
        z.literal("increased-budget"),
      ]),
    }),
  })
  .refine(
    (value) =>
      value.author.publish_target === [value.network.alias, value.name].join("/") &&
      value.network.protocol === ["", value.network.alias, value.name, "1"].join("/"),
  );

export type PlanDraft = z.infer<typeof planDraft>;

// Count member separators outside strings in syntactically valid JSON. Parsing
// collapses duplicate keys, including escaped spellings. The closed draft has no
// transforms or defaults, so the member count must survive serialization.
function members(json: string) {
  let quoted = false;
  let count = 0;
  for (let i = 0; i < json.length; ++i) {
    if (quoted && json[i] === "\\") ++i;
    else if (json[i] === '"') quoted = !quoted;
    else if (!quoted && json[i] === ":") ++count;
  }
  return count;
}

export function parsePlanDraft(json: string): PlanDraft {
  if (!json.length || json.length > maxBytes || new TextEncoder().encode(json).length > maxBytes) {
    throw new Error("Invalid plan size");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    throw new Error("Invalid plan JSON");
  }
  const draft = planDraft.safeParse(parsed);
  if (!draft.success) throw new Error("Invalid plan draft");
  if (members(json) !== members(JSON.stringify(draft.data)))
    throw new Error("Duplicate plan field");
  return draft.data;
}

export function serializePlanDraft(draft: PlanDraft): string {
  const validated = planDraft.safeParse(draft);
  if (!validated.success) throw new Error("Invalid plan draft");
  return JSON.stringify(validated.data);
}
