import { createHash } from "node:crypto";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  BuildAgentReplySchema, BuildAgentRequestSchema, BuildReviewSchema, Control,
  InspectBuildRequestSchema, TestBuildReplySchema, TestBuildRequestSchema,
} from "../generated/bunker/control/v1/control_pb";
import { type AgentDraft, type AgentLanguage, type WasmBuild, validBuild } from "../wasm-setup";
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
    const review = {
      ...(language === "c" ? {} : { language }),
      component: value.component_sha256, receipt: digest(raw), source: value.source_sha256,
      input: value.input_sha256, expected: value.expected_reply_sha256, route: value.route,
    };
    if (language && value.matched_builds === 2 && validBuild(review)) return review;
  } catch {
    // Refuse malformed data without disclosing any of the response.
  }
  throw new ControlError("incompatible");
}

async function request<T>(
  profile: string, signal: AbortSignal, method: { name: string }, timeout: number,
  encode: (header: OperationHeader) => Uint8Array, decode: (raw: Buffer, id: string) => T,
) {
  return withSession(profile, signal, timeout + 1000, async (session, target) => {
    const path = `/${Control.typeName}/${method.name}`;
    const signed = await sign(session, target, "lifecycle", path, encode);
    const raw = await unary(session, signed.path, signed.request, timeout);
    return decode(raw, signed.requestId);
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
