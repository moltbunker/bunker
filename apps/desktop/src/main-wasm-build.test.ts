import { beforeEach, expect, test, vi } from "vitest";
import { prepareAgent } from "./control/agent-client";
import { AgentFailure } from "./control/agents";
import * as builder from "./control/build-client";
import { ControlError } from "./control/endpoint";
import { BuildFailure } from "./control/grpc";
import { openOwner } from "./control/owner-client";
import { compileAgent, hash, inspectBuild, testAgent } from "./main-wasm-build";
import { WasmPreparation } from "./main-wasm-setup";
import type { Operation } from "./main-wasm-tools";
import { type AgentDraft, type WasmBuild, setupReply } from "./wasm-setup";

const { choose, select, confirm, stat, open } = vi.hoisted(() => ({
  choose: vi.fn(),
  select: vi.fn(),
  confirm: vi.fn(),
  stat: vi.fn(),
  open: vi.fn(),
}));

// Keep all selections, folder identities and responses in memory. The actual
// main-process consent, receipt, output and stale-selection guards still run.
vi.mock("electron", () => ({
  app: { getPath: () => "/private/tmp", focus: vi.fn() },
  dialog: { showSaveDialog: choose, showOpenDialog: select, showMessageBox: confirm },
}));
vi.mock("node:fs", () => ({ constants: {}, lstatSync: stat }));
vi.mock("node:fs/promises", () => ({ open }));
vi.mock("./local-node", () => ({ ownedDirectory: () => 501 }));
vi.mock("./control/agent-client", () => ({ prepareAgent: vi.fn() }));
vi.mock("./control/owner-client", () => ({ openOwner: vi.fn() }));
vi.mock("./control/build-client", () => ({
  buildAgent: vi.fn(),
  inspectBuild: vi.fn(),
  resumeBuild: vi.fn(),
  testBuild: vi.fn(),
}));

const folder = { path: "/private/tmp/example", dev: 10n, ino: 11n };
const draft: AgentDraft = {
  language: "rust",
  name: "example",
  route: "hello",
  source: "fn main() {}",
  input: "café",
  expected: "world",
};
const review: WasmBuild = {
  language: draft.language,
  component: "1".repeat(64),
  receipt: "2".repeat(64),
  source: hash(draft.source),
  input: hash(draft.input),
  expected: hash(draft.expected),
  route: draft.route,
};
const build = { name: "example", folder, review, created: true };
const result = { review, reply: Buffer.from(draft.expected) };
const entry = { uid: 501n, mode: 0o40700n, dev: folder.dev, ino: folder.ino };
let controller: AbortController;
let op: Operation;
const compile = () => compileAgent(op, draft, [op.profile]);

beforeEach(() => {
  vi.resetAllMocks();
  controller = new AbortController();
  op = {
    window: { focus: vi.fn() } as unknown as Operation["window"],
    profile: "/private/tmp/profile",
    signal: controller.signal,
    current: () => !controller.signal.aborted,
  };
  choose.mockResolvedValue({ canceled: false, filePath: folder.path });
  confirm.mockResolvedValue({ response: 1 });
  stat.mockImplementation((_path, options) => (options.bigint ? entry : undefined));
  vi.mocked(builder.buildAgent).mockResolvedValue(result);
  vi.mocked(builder.inspectBuild).mockResolvedValue(review);
  vi.mocked(builder.testBuild).mockResolvedValue(Buffer.from("again"));
});

test("approval precedes the daemon build, independent inspection and a digest-bound test", async () => {
  confirm.mockImplementationOnce(async () => {
    expect(builder.buildAgent).not.toHaveBeenCalled();
    return { response: 1 };
  });
  const completed = await compile();
  expect(completed).toEqual({ build, reply: draft.expected });
  const prompt = confirm.mock.calls[0]?.[1];
  expect(prompt).toMatchObject({ cancelId: 0, defaultId: 0, signal: op.signal });
  for (const item of [folder.path, review.source, review.input, review.expected])
    expect(prompt.detail).toContain(item);
  expect(builder.buildAgent).toHaveBeenCalledExactlyOnceWith(
    op.profile,
    op.signal,
    folder.path,
    draft,
  );
  expect(builder.inspectBuild).toHaveBeenCalledExactlyOnceWith(op.profile, op.signal, folder.path);
  expect(builder.buildAgent).toHaveBeenCalledBefore(vi.mocked(builder.inspectBuild));
  expect(await testAgent(op, completed.build, "new input")).toBe("again");
  expect(builder.testBuild).toHaveBeenCalledExactlyOnceWith(
    op.profile,
    op.signal,
    `${folder.path}/agent.wasm`,
    review,
    "new input",
  );
  expect(open).not.toHaveBeenCalled();
});

const project = "/private/tmp/Paper Index";
const output = `${project}/.bunker/build-012345abcdef`;
test.each([
  { selected: project, name: "paper-index" },
  { selected: output, name: "build-012345abcdef" },
])("prepares the reviewed name and resolved build directory for $selected", async ({ selected, name }) => {
  const preparation = new WasmPreparation();
  const owner = "3".repeat(64);
  select.mockResolvedValueOnce({ canceled: false, filePaths: [selected] })
    .mockResolvedValueOnce({ canceled: false, filePaths: ["/private/tmp/owner/owner.vault"] });
  vi.mocked(builder.resumeBuild).mockResolvedValueOnce({ output, review });
  vi.mocked(openOwner).mockResolvedValueOnce({ key: owner, generation: 1n });
  vi.mocked(prepareAgent).mockRejectedValueOnce(new AgentFailure("busy"));

  const preview = await preparation.perform(op, ["inspect"]);
  expect(setupReply("inspect", preview)).toEqual({ ok: true, name, build: review });
  expect(builder.resumeBuild).toHaveBeenCalledExactlyOnceWith(op.profile, op.signal, selected);
  await preparation.perform(op, ["open-owner"]);
  await expect(preparation.perform(op, ["release", draft.input])).rejects.toMatchObject({ code: "busy" });
  expect(prepareAgent).toHaveBeenCalledExactlyOnceWith(op.profile, op.signal, {
    name, buildDir: output, component: review.component, receipt: review.receipt, owner, input: draft.input,
  });
  expect(confirm).not.toHaveBeenCalled();
});

test("cancellation, existing folders and protected destinations block the operation before RPC", async () => {
  choose.mockResolvedValueOnce({ canceled: true });
  await expect(compile()).rejects.toMatchObject({ code: "cancelled" });
  for (const filePath of [
    op.profile,
    `${op.profile}/nested`,
    "/private/tmp/tool.asar/file",
    "relative",
  ]) {
    choose.mockResolvedValueOnce({ canceled: false, filePath });
    await expect(compile()).rejects.toMatchObject({ code: "destination" });
  }
  stat.mockReturnValueOnce(entry);
  await expect(compile()).rejects.toMatchObject({ code: "destination" });
  expect(confirm).not.toHaveBeenCalled();
  confirm.mockResolvedValueOnce({ response: 0 });
  await expect(compile()).rejects.toMatchObject({ code: "cancelled" });
  expect(builder.buildAgent).not.toHaveBeenCalled();
  expect(builder.inspectBuild).not.toHaveBeenCalled();
});

test("refuses a mismatch or a changed reviewed receipt, source, input, language or route", async () => {
  vi.mocked(builder.buildAgent).mockResolvedValueOnce({ ...result, reply: Buffer.from("other") });
  await expect(compile()).rejects.toMatchObject({ code: "mismatch" });
  expect(builder.inspectBuild).not.toHaveBeenCalled();
  for (const change of [
    { receipt: "3".repeat(64) },
    { source: "4".repeat(64) },
    { input: "5".repeat(64) },
    { expected: "6".repeat(64) },
    { language: "go" as const },
    { route: "other" },
  ]) {
    vi.mocked(builder.inspectBuild).mockResolvedValueOnce({ ...review, ...change });
    await expect(compile()).rejects.toMatchObject({ code: "validation" });
  }
  expect(builder.testBuild).not.toHaveBeenCalled();
});

test("rejects replaced folders both before and after the daemon responds", async () => {
  stat.mockReturnValueOnce({ ...entry, ino: 12n });
  await expect(inspectBuild(op, folder)).rejects.toMatchObject({ code: "stale" });
  expect(builder.inspectBuild).not.toHaveBeenCalled();
  vi.mocked(builder.inspectBuild).mockImplementationOnce(async () => {
    stat.mockReturnValue({ ...entry, dev: 20n });
    return review;
  });
  await expect(compile()).rejects.toMatchObject({ code: "stale" });
  await expect(testAgent(op, build, "")).rejects.toMatchObject({ code: "stale" });
  expect(builder.testBuild).not.toHaveBeenCalled();
});

test("maps daemon refusals to closed setup codes without leaking diagnostics or retrying", async () => {
  const failures = [
    [new BuildFailure("wasm_create_validation"), "validation"],
    [new BuildFailure("wasm_create_mismatch"), "mismatch"],
    [new BuildFailure("wasm_create_toolchain"), "unavailable"],
    [new BuildFailure("private diagnostic"), "compile"],
    [new AgentFailure("busy"), "capacity"],
    [new AgentFailure("unsupported"), "node"],
    [new ControlError("timeout"), "timeout"],
    [new ControlError("denied"), "node"],
    [new Error("private diagnostic"), "compile"],
  ] as const;
  for (const [error, code] of failures) {
    vi.mocked(builder.buildAgent).mockRejectedValueOnce(error);
    await expect(compile()).rejects.toMatchObject({ code, message: code });
  }
  expect(builder.buildAgent).toHaveBeenCalledTimes(failures.length);
  expect(builder.inspectBuild).not.toHaveBeenCalled();
});

test("an aborted build cannot return a late success or start inspection", async () => {
  vi.mocked(builder.buildAgent).mockImplementationOnce(async () => {
    controller.abort();
    return result;
  });
  await expect(compile()).rejects.toMatchObject({ code: "cancelled" });
  expect(builder.buildAgent).toHaveBeenCalledOnce();
  expect(builder.inspectBuild).not.toHaveBeenCalled();
});

test("only a just-created build can be tested, and replies must be bounded UTF-8", async () => {
  await expect(testAgent(op, { ...build, created: false }, "")).rejects.toMatchObject({
    code: "stale",
  });
  expect(builder.testBuild).not.toHaveBeenCalled();
  for (const bytes of [Buffer.from([0xff]), Buffer.from("a\0b"), Buffer.alloc(65537, 65)]) {
    vi.mocked(builder.testBuild).mockResolvedValueOnce(bytes);
    await expect(testAgent(op, build, "")).rejects.toMatchObject({ code: "output" });
  }
});
