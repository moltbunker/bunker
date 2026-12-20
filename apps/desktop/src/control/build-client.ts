import { basename, dirname, join, normalize } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { AgentFailure } from "./agents";
import { createHash } from "node:crypto";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  BuildStatusSchema, BuildStatusRequestSchema,
  BuildAgentReplySchema, BuildAgentRequestSchema, BuildReviewSchema, Control,
  InspectBuildRequestSchema, TestBuildReplySchema, TestBuildRequestSchema,
} from "../generated/bunker/control/v1/control_pb";
import { type AgentDraft, type AgentLanguage, type WasmBuild, siteProbe, validBuild } from "../wasm-setup";
import { type OperationHeader, sign, withSession } from "./client";
import { ControlError } from "./endpoint";
import { unary } from "./grpc";

const digest = (data: Uint8Array | string) => createHash("sha256").update(data).digest("hex");
const profiles = new Map<string, AgentLanguage>([
  ["local-c-v1", "c"], ["local-rust-v1", "rust"], ["local-ts-v1", "typescript"],
  ["local-js-v1", "javascript"], ["local-python-v1", "python"], ["local-tinygo-v1", "go"],
]);

export function reviewReceipt(raw: Uint8Array): WasmBuild {
  try {
    const value = JSON.parse(Buffer.from(raw).toString("utf8"));
    const keys = ["profile", "source_sha256", "image_sha256", "kit_sha256", "route",
      "input_sha256", "expected_reply_sha256", "core_sha256", "component_sha256", "matched_builds"];
    if (raw.length > 4096 || !Buffer.from(raw).equals(Buffer.from(JSON.stringify(value, keys))) ||
        keys.some((key) => key.endsWith("_sha256") && (typeof value[key] !== "string" ||
          !/^[0-9a-f]{64}$/.test(value[key]) || /^0+$/.test(value[key]))))
      throw new ControlError("incompatible");
    const language = profiles.get(value.profile);
    const website = value.profile === "local-site-v1" && value.input_sha256 === digest(siteProbe) &&
      value.image_sha256 === "328223abee5e1b9a3bb75e533dd56c9ba5298de8cc317437a2cbc834eb0f2844" &&
      value.kit_sha256 === "ebb5fe23ef4ec654f0e7e740c37929cccba285a9316bf1bf2f0151e6d8bea0f5";
    const review = {
      ...(website ? { website: true as const } : language === "c" ? {} : { language }),
      component: value.component_sha256, receipt: digest(raw), source: value.source_sha256,
      input: value.input_sha256, expected: value.expected_reply_sha256, route: value.route,
    };
    if ((language || website) && value.matched_builds === 2 && validBuild(review)) return review;
  } catch {
    // Refuse malformed data without disclosing any of the response.
  }
  throw new ControlError("incompatible");
}

async function request<T>(
  profile: string, signal: AbortSignal, method: { name: string }, timeout: number,
  encode: (header: OperationHeader) => Uint8Array, decode: (raw: Buffer, id: string, generation: bigint) => T,
) {
  return withSession(profile, signal, timeout + 1000, async (session, target) => {
    const path = `/${Control.typeName}/${method.name}`;
    const signed = await sign(session, target, "lifecycle", path, encode);
    const raw = await unary(session, signed.path, signed.request, timeout);
    return decode(raw, signed.requestId, signed.generation);
  });
}

export function inspectBuild(profile: string, signal: AbortSignal, directory: string) {
  return request(profile, signal, Control.method.inspectBuild, 15_000,
    (header) => toBinary(InspectBuildRequestSchema, create(InspectBuildRequestSchema, { header, directory })),
    (raw, id) => {
      const r = fromBinary(BuildReviewSchema, raw, { readUnknownFields: false });
      if (r.requestId !== id || !raw.equals(toBinary(BuildReviewSchema, r)) ||
          r.componentBytes < 1n || r.componentBytes > 67108864n) throw new ControlError("incompatible");
      return reviewReceipt(r.receipt);
    });
}

export function buildAgent(profile: string, signal: AbortSignal, directory: string, draft: AgentDraft) {
  return request(profile, signal, Control.method.buildAgent, 175_000,
    (header) => toBinary(BuildAgentRequestSchema, create(BuildAgentRequestSchema, {
      header, directory, language: draft.language, route: draft.route, source: Buffer.from(draft.source),
      sourceSha256: Buffer.from(digest(draft.source), "hex"), input: Buffer.from(draft.input),
      expectedSha256: Buffer.from(digest(draft.expected), "hex"), saveSource: true,
    })),
    (raw, id) => {
      const r = fromBinary(BuildAgentReplySchema, raw, { readUnknownFields: false });
      if (r.requestId !== id || !raw.equals(toBinary(BuildAgentReplySchema, r)) ||
          !Buffer.from(r.reply).equals(Buffer.from(draft.expected))) throw new ControlError("incompatible");
      const review = reviewReceipt(r.receipt);
      if ((review.language ?? "c") !== draft.language || review.route !== draft.route ||
          review.source !== digest(draft.source) || review.expected !== digest(draft.expected) ||
          review.input !== digest(draft.input)) throw new ControlError("incompatible");
      return { review, reply: Buffer.from(r.reply) };
    });
}

export function testBuild(profile: string, signal: AbortSignal, component: string, review: WasmBuild, input: string) {
  return request(profile, signal, Control.method.testBuild, 175_000,
    (header) => toBinary(TestBuildRequestSchema, create(TestBuildRequestSchema, {
      header, component, componentSha256: Buffer.from(review.component, "hex"), route: review.route, input: Buffer.from(input),
    })),
    (raw, id) => {
      const r = fromBinary(TestBuildReplySchema, raw, { readUnknownFields: false });
      if (r.requestId !== id || !raw.equals(toBinary(TestBuildReplySchema, r)) ||
          Buffer.from(r.componentSha256).toString("hex") !== review.component) throw new ControlError("incompatible");
      return Buffer.from(r.reply);
    });
}

// A selection can be an original project or a one-shot build folder.
// Only the main process sees filesystem paths and operation identifiers.
type Selector = { directory: string; operationId?: never } | { operationId: string; directory?: never };
const selected = (value: string) => value.startsWith("/") && value !== "/" && !value.endsWith("/") &&
  normalize(value) === value && Buffer.byteLength(value) < 1024 && !/\p{Cc}/u.test(value);

export function buildStatus(profile: string, signal: AbortSignal, selector: Selector) {
  return request(profile, signal, Control.method.getBuildStatus, 15_000,
    (header) => {
      const bytes = toBinary(BuildStatusRequestSchema, create(BuildStatusRequestSchema, { header, ...selector }));
      if (bytes.length > 4096) throw new ControlError("incompatible");
      return bytes;
    },
    (raw, id, generation) => {
      const r = fromBinary(BuildStatusSchema, raw, { readUnknownFields: false });
      if (r.requestId !== id || r.generation !== generation || !raw.equals(toBinary(BuildStatusSchema, r)) ||
          !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(r.operationId) ||
          (r.kind === "repository" && r.state !== "built" ? r.directory !== "" : !selected(r.directory)) ||
          (selector.operationId !== undefined && r.operationId !== selector.operationId) ||
          (selector.directory !== undefined && r.directory !== selector.directory) ||
          (r.kind !== "project" && r.kind !== "source" && r.kind !== "repository")) throw new ControlError("incompatible");
      if (r.state === "built") {
        if (!selected(r.output) || r.componentBytes < 1n || r.componentBytes > 67108864n ||
            ((r.output !== r.directory || r.kind === "repository") && (r.kind === "source" || dirname(r.output) !== join(r.directory, ".bunker") ||
              !/^build-[a-f0-9]{12}$/.test(basename(r.output))))) throw new ControlError("incompatible");
        return { operationId: r.operationId, directory: r.directory, state: r.state, output: r.output, review: reviewReceipt(r.receipt) };
      }
      if (!["running", "failed", "interrupted", "changed"].includes(r.state) ||
          r.componentBytes !== 0n || r.output || r.receipt.length) throw new ControlError("incompatible");
      return { operationId: r.operationId, directory: r.directory, state: r.state };
    });
}

export async function resumeBuild(profile: string, signal: AbortSignal, directory: string) {
  let status: Awaited<ReturnType<typeof buildStatus>>;
  try {
    status = await buildStatus(profile, signal, { directory });
  } catch (e) {
    // Builds exported before the journal was introduced remain importable.
    if (!(e instanceof AgentFailure && e.code === "missing")) throw e;
    return { output: directory, review: await inspectBuild(profile, signal, directory) };
  }
  const end = performance.now() + 180_000;
  while (status.state === "running") {
    if (performance.now() >= end) throw new ControlError("timeout");
    await delay(750, undefined, { signal });
    status = await buildStatus(profile, signal, { operationId: status.operationId });
    if (status.directory !== directory) throw new ControlError("incompatible");
  }
  if (!status.review || !status.output) throw new AgentFailure("state");
  return { output: status.output, review: status.review };
}
