import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { beforeEach, expect, test, vi } from "vitest";
import {
  BuildAgentReplySchema,
  BuildAgentRequestSchema,
  BuildReviewSchema,
  BuildStatusSchema,
  BuildStatusRequestSchema,
  Control,
  HeaderSchema,
  InspectBuildRequestSchema,
  TestBuildReplySchema,
  TestBuildRequestSchema,
} from "../generated/bunker/control/v1/control_pb";
import type { AgentDraft } from "../wasm-setup";
import { buildAgent, buildStatus, inspectBuild, resumeBuild, reviewReceipt, testBuild } from "./build-client";
import { sign, withSession } from "./client";

vi.mock("./client", () => ({ sign: vi.fn(), withSession: vi.fn() }));

const digest = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");
const directory = "/private/tmp/example";
const component = "e".repeat(64);
const requestId = "a".repeat(32);
const target = { dir: "/private/tmp/profile", profile: "b".repeat(64), socket: "unused" };
const signal = new AbortController().signal;
const draft: AgentDraft = {
  name: "example",
  language: "python",
  route: "greet",
  source: 'def greet(): return "é"',
  input: "café",
  expected: "é",
};
function receipt(change = {}) {
  return Buffer.from(
    JSON.stringify({
      profile: "local-python-v1",
      source_sha256: digest(draft.source),
      image_sha256: "1".repeat(64),
      kit_sha256: "2".repeat(64),
      route: draft.route,
      input_sha256: digest(draft.input),
      expected_reply_sha256: digest(draft.expected),
      core_sha256: "3".repeat(64),
      component_sha256: component,
      matched_builds: 2,
      ...change,
    }),
  );
}
const review = {
  language: draft.language,
  component,
  receipt: digest(receipt()),
  route: draft.route,
  source: digest(draft.source),
  input: digest(draft.input),
  expected: digest(draft.expected),
};
const buildReply = (change = {}) =>
  Buffer.from(
    toBinary(
      BuildAgentReplySchema,
      create(BuildAgentReplySchema, {
        requestId,
        receipt: receipt(),
        reply: Buffer.from(draft.expected),
        ...change,
      }),
    ),
  );
const inspection = (change = {}) =>
  Buffer.from(
    toBinary(
      BuildReviewSchema,
      create(BuildReviewSchema, {
        requestId,
        receipt: receipt(),
        componentBytes: 67108864n,
        ...change,
      }),
    ),
  );
const tested = (change = {}) =>
  Buffer.from(
    toBinary(
      TestBuildReplySchema,
      create(TestBuildReplySchema, {
        requestId,
        componentSha256: Buffer.from(component, "hex"),
        reply: Buffer.from("ok"),
        ...change,
      }),
    ),
  );

// Run the actual framing and protobuf code against a memory stream. No native
// transport, credentials, files, VM or Electron process participate.
const request = vi.fn();
function respond(payload?: Buffer, status = "0", message = "") {
  const frame = Buffer.alloc(5 + (payload?.length ?? 0));
  if (payload) {
    frame.writeUInt32BE(payload.length, 1);
    frame.set(payload, 5);
  }
  const stream = Readable.from(payload ? [frame.subarray(0, 3), frame.subarray(3)] : []);
  const end = vi.fn((_body: Buffer) => {
    stream.emit("response", { ":status": 200, "content-type": "application/grpc+proto" });
    stream.emit("trailers", { "grpc-status": status, "grpc-message": message });
  });
  request.mockReturnValueOnce(Object.assign(stream, { end }));
  return () => {
    const body = end.mock.calls[0]?.[0] ?? Buffer.alloc(0);
    expect(body[0]).toBe(0);
    expect(body.readUInt32BE(1)).toBe(body.length - 5);
    return body.subarray(5);
  };
}

beforeEach(() => {
  vi.clearAllMocks();
  request.mockReset();
  vi.mocked(withSession).mockImplementation((_dir, _signal, _timeout, call) =>
    call({ request } as unknown as Parameters<typeof sign>[0], target),
  );
  vi.mocked(sign).mockImplementation(async (_session, _target, _role, path, encode) => ({
    path,
    requestId,
    generation: 1n,
    request: encode(create(HeaderSchema, { major: 1, profile: target.profile, requestId })),
  }));
});

test("signs each exact build operation and sends the selected bytes and digests", async () => {
  const compile = respond(buildReply());
  const inspect = respond(inspection());
  const run = respond(tested());
  expect(await buildAgent(target.dir, signal, directory, draft)).toEqual({
    review,
    reply: Buffer.from(draft.expected),
  });
  expect(await inspectBuild(target.dir, signal, directory)).toEqual(review);
  const file = `${directory}/agent.wasm`;
  expect(await testBuild(target.dir, signal, file, review, "new")).toEqual(Buffer.from("ok"));
  const header = { profile: target.profile, requestId };
  const q = fromBinary(BuildAgentRequestSchema, compile());
  expect(q).toMatchObject({
    header,
    directory,
    language: draft.language,
    route: draft.route,
    saveSource: true,
  });
  expect(Buffer.from(q.source)).toEqual(Buffer.from(draft.source));
  expect(Buffer.from(q.input)).toEqual(Buffer.from(draft.input));
  expect(Buffer.from(q.sourceSha256).toString("hex")).toBe(review.source);
  expect(Buffer.from(q.expectedSha256).toString("hex")).toBe(review.expected);
  expect(fromBinary(InspectBuildRequestSchema, inspect())).toMatchObject({ header, directory });
  const probe = fromBinary(TestBuildRequestSchema, run());
  expect(probe).toMatchObject({
    header,
    component: file,
    route: draft.route,
    proposalDirectory: "",
  });
  expect(Buffer.from(probe.componentSha256).toString("hex")).toBe(component);
  expect(Buffer.from(probe.input).toString()).toBe("new");
  const calls = [
    ["BuildAgent", 175000],
    ["InspectBuild", 15000],
    ["TestBuild", 175000],
  ] as const;
  expect(request).toHaveBeenCalledTimes(calls.length);
  for (const [i, [name, timeout]] of calls.entries()) {
    const path = `/${Control.typeName}/${name}`;
    expect(vi.mocked(sign).mock.calls[i]?.slice(1, 4)).toEqual([target, "lifecycle", path]);
    expect(vi.mocked(withSession).mock.calls[i]?.slice(0, 3)).toEqual([
      target.dir,
      signal,
      timeout + 1000,
    ]);
    expect(request.mock.calls[i]?.[0]).toMatchObject({
      ":path": path,
      "grpc-timeout": `${timeout}m`,
    });
  }
});

test("accepts only known toolchain profiles, two matching builds and valid public pins", () => {
  for (const [profile, language] of Object.entries({
    "local-c-v1": "c",
    "local-rust-v1": "rust",
    "local-ts-v1": "typescript",
    "local-js-v1": "javascript",
    "local-python-v1": "python",
    "local-tinygo-v1": "go",
  })) {
    const raw = receipt({ profile });
    const parsed = reviewReceipt(raw);
    expect(parsed.language ?? "c").toBe(language);
    expect(parsed.receipt).toBe(digest(raw));
  }
  for (const raw of [
    Buffer.from("private diagnostic"),
    receipt({ profile: "unknown" }),
    receipt({ matched_builds: 1 }),
    receipt({ kit_sha256: null }),
    receipt({ image_sha256: "invalid" }),
    receipt({ core_sha256: undefined }),
    receipt({ unrecognized: "ignored" }),
    receipt({ component_sha256: "0".repeat(64) }),
    receipt({ source_sha256: "invalid" }),
    receipt({ route: "../bad" }),
    receipt({ expected_reply_sha256: null }),
  ])
    expect(() => reviewReceipt(raw)).toThrow("incompatible");
});

test("only recognizes the fixed website package recipe with a matching manifest probe", () => {
  const manifest = "b".repeat(64);
  const site = {
    profile: "local-site-v1", route: "site", source_sha256: manifest, expected_reply_sha256: manifest,
    image_sha256: "328223abee5e1b9a3bb75e533dd56c9ba5298de8cc317437a2cbc834eb0f2844",
    kit_sha256: "ebb5fe23ef4ec654f0e7e740c37929cccba285a9316bf1bf2f0151e6d8bea0f5",
    input_sha256: digest(Buffer.from("manifest")),
  };
  const parsed = reviewReceipt(receipt(site));
  expect(parsed).toMatchObject({ website: true, route: "site", expected: manifest });
  expect(parsed.language).toBeUndefined();
  for (const changed of [{ route: "upper" }, { input_sha256: manifest }, { kit_sha256: manifest },
    { image_sha256: manifest }, { source_sha256: "c".repeat(64) }, { matched_builds: 1 }])
    expect(() => reviewReceipt(receipt({ ...site, ...changed }))).toThrow("incompatible");
});

test("rejects unbound, duplicate and inconsistent replies without another build", async () => {
  const good = buildReply();
  for (const raw of [
    buildReply({ requestId: "other" }),
    buildReply({ receipt: receipt({ profile: "local-rust-v1" }) }),
    buildReply({ receipt: receipt({ source_sha256: digest("another source") }) }),
    buildReply({ reply: Buffer.from("other") }),
    Buffer.concat([good, good]),
    Buffer.concat([good, Buffer.from([96, 1])]),
  ]) {
    respond(raw);
    await expect(buildAgent(target.dir, signal, directory, draft)).rejects.toThrow("incompatible");
  }
  for (const raw of [
    inspection({ requestId: "other" }),
    inspection({ componentBytes: 0n }),
    inspection({ componentBytes: 67108865n }),
  ]) {
    respond(raw);
    await expect(inspectBuild(target.dir, signal, directory)).rejects.toThrow("incompatible");
  }
  for (const raw of [
    tested({ requestId: "other" }),
    tested({ componentSha256: Buffer.alloc(32, 1) }),
  ]) {
    respond(raw);
    await expect(testBuild(target.dir, signal, directory, review, "test")).rejects.toThrow(
      "incompatible",
    );
  }
  expect(request).toHaveBeenCalledTimes(11);
});

test("recognizes build stages only for an empty BuildAgent refusal", async () => {
  respond(undefined, "9", "wasm_create_mismatch");
  await expect(buildAgent(target.dir, signal, directory, draft)).rejects.toMatchObject({
    stage: "wasm_create_mismatch",
  });
  respond(undefined, "8", "wasm_create_capacity");
  await expect(buildAgent(target.dir, signal, directory, draft)).rejects.toMatchObject({
    stage: "wasm_create_capacity",
  });
  for (const [raw, message] of [
    [undefined, "private diagnostic"],
    [buildReply(), "wasm_create_test"],
  ] as const) {
    respond(raw, "9", message);
    await expect(buildAgent(target.dir, signal, directory, draft)).rejects.toMatchObject({
      code: "state",
      message: "state",
    });
  }
  respond(undefined, "9", "wasm_create_timeout");
  await expect(inspectBuild(target.dir, signal, directory)).rejects.toMatchObject({
    code: "state",
    message: "state",
  });
  respond(undefined, "12", "unsupported");
  await expect(buildAgent(target.dir, signal, directory, draft)).rejects.toMatchObject({
    code: "unsupported",
  });
  expect(request).toHaveBeenCalledTimes(6);
});

const recorded = (change = {}) => Buffer.from(toBinary(BuildStatusSchema, create(BuildStatusSchema, {
  requestId, generation: 1n, operationId: "operation", directory, kind: "project", state: "built",
  output: `${directory}/.bunker/build-123456abcdef`, componentBytes: 1234n, receipt: receipt(), ...change,
})));

test("import waits by ID, even when another build could become the latest", async () => {
  const first = respond(recorded({ state: "running", receipt: new Uint8Array(), output: "", componentBytes: 0n }));
  const second = respond(recorded());
  expect(await resumeBuild(target.dir, signal, directory)).toEqual({
    output: `${directory}/.bunker/build-123456abcdef`, review,
  });
  expect(fromBinary(BuildStatusRequestSchema, first())).toMatchObject({ directory, operationId: "" });
  expect(fromBinary(BuildStatusRequestSchema, second())).toMatchObject({ directory: "", operationId: "operation" });
});

test("import only asks the daemon for legacy inspection on a missing entry", async () => {
  respond(undefined, "5");
  respond(inspection());
  expect(await resumeBuild(target.dir, signal, directory)).toEqual({ output: directory, review });
  respond(undefined, "12");
  await expect(resumeBuild(target.dir, signal, directory)).rejects.toMatchObject({ code: "unsupported" });
  respond(recorded({ state: "interrupted", receipt: new Uint8Array(), output: "", componentBytes: 0n }));
  await expect(resumeBuild(target.dir, signal, directory)).rejects.toMatchObject({ code: "state" });
  expect(request).toHaveBeenCalledTimes(4);
});

test("rejects a stale generation, different selection, changed scope and unbound result", async () => {
  for (const change of [{ generation: 2n }, { directory: "/elsewhere" }, { kind: "source" },
    { operationId: "other" }, { output: `${directory}/.bunker/other` }, { state: "failed" },
    { state: "completed" }, { componentBytes: 0n }, { requestId: "different" }]) {
    respond(recorded(change));
    await expect(buildStatus(target.dir, signal, { operationId: "operation" })).rejects.toThrow("incompatible");
  }
});
