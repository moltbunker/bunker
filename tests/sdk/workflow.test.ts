import { EventEmitter } from "node:events";
import { afterEach, expect, test, vi } from "vitest";
import {
  LocalBunker,
  UnconfirmedMutationError,
  type WorkflowRequest,
} from "../../sdk/typescript/src/local";

const spawn = vi.hoisted(() => vi.fn());
vi.mock("node:child_process", () => ({ spawn }));

const connection = { binary: "/trusted/bin/bunker", profile: "/private/test-node" };
const sdk = new LocalBunker(connection);
const operation = "9a".repeat(32);
const target = { operation, generation: "9007199254740993", id: "request.1" };
const status = { ...target, action: "status" } as const;
const dispatch = { ...target, action: "dispatch" } as const;
const queued = { operation, binding: "model-complete", phase: "queued", reply: "" };
const line = (value: unknown) => `${JSON.stringify(value)}\n`;

// The CLI transport is isolated here so we can exercise malformed replies
// and lost writes that a healthy local daemon would not produce.
function transport(pipe = false) {
  const child = Object.assign(new EventEmitter(), {
    pid: 123,
    kill: vi.fn(),
    stdin: pipe ? Object.assign(new EventEmitter(), { end: vi.fn() }) : null,
    stdout: new EventEmitter(),
    stderr: new EventEmitter(),
  });
  spawn.mockReturnValueOnce(child);
  const close = (stdout: string, stderr = "", code = 0) => {
    if (stdout) child.stdout.emit("data", Buffer.from(stdout));
    if (stderr) child.stderr.emit("data", Buffer.from(stderr));
    child.emit("close", code);
  };
  return { child, close };
}

afterEach(() => {
  spawn.mockReset();
  vi.useRealTimers();
});

test("submit and approval use exactly one bounded hex line on a private stdin", async () => {
  for (const action of ["submit", "approve"] as const) {
    const { child, close } = transport(true);
    const packet = Buffer.alloc(action === "submit" ? 32768 : 4096, 0xcb);
    const pending = sdk.workflow({ ...target, action, packet }, { timeoutMs: 15000 });
    expect(spawn).toHaveBeenLastCalledWith(
      connection.binary,
      [
        "workflow",
        action,
        "--generation",
        target.generation,
        "--id",
        target.id,
        "--operation",
        operation,
        "--profile",
        connection.profile,
        "--timeout",
        "15000ms",
      ],
      { cwd: "/", shell: false, env: {}, stdio: ["pipe", "pipe", "pipe"] },
    );
    expect(child.stdin?.end).toHaveBeenCalledExactlyOnceWith(`${packet.toString("hex")}\n`);
    const result = {
      ...queued,
      binding: "email-send",
      phase: action === "submit" ? "pending_approval" : "queued",
    };
    close(line(result));
    await expect(pending).resolves.toEqual(result);
  }
  expect(spawn).toHaveBeenCalledTimes(2);
});

test("reconcile submits a recovered receipt once, without dispatching again", async () => {
  const { child, close } = transport(true);
  const packet = Buffer.alloc(32768, 0xab);
  const pending = sdk.workflow({ ...target, action: "reconcile", packet });
  expect(spawn).toHaveBeenCalledOnce();
  expect(spawn.mock.lastCall?.[1].slice(0, 2)).toEqual(["workflow", "reconcile"]);
  expect(child.stdin?.end).toHaveBeenCalledExactlyOnceWith(`${packet.toString("hex")}\n`);
  const result = { ...queued, phase: "completed", reply: "0001ff" };
  close(line(result));
  await expect(pending).resolves.toEqual(result);
});

test("dispatch surfaces uncertainty and status returns the exact completed bytes", async () => {
  for (const request of [dispatch, status]) {
    const { close } = transport();
    const pending = sdk.workflow(request);
    expect(spawn.mock.lastCall?.[2].stdio[0]).toBe("ignore");
    const result = {
      operation,
      binding: "repository-read",
      ...(request.action === "dispatch"
        ? { phase: "uncertain", reply: "" }
        : { phase: "completed", reply: "ff".repeat(16384) }),
    };
    close(line(result));
    await expect(pending).resolves.toEqual(result);
  }
  expect(spawn).toHaveBeenCalledTimes(2);
});

test("rejects malformed, oversized or unexpected input without launching the CLI", async () => {
  for (const request of [
    { ...dispatch, operation: "0".repeat(64) },
    { ...dispatch, operation: operation.toUpperCase() },
    { ...dispatch, id: "../invalid" },
    { ...dispatch, generation: "0" },
    { ...dispatch, generation: "18446744073709551616" },
    { ...dispatch, packet: new Uint8Array(1) },
    { ...status, url: "https://recipient.invalid" },
    { ...target, action: "submit" },
    { ...target, action: "submit", packet: new Uint8Array(32769) },
    { ...target, action: "reconcile", packet: new Uint8Array(32769) },
    { ...target, action: "reconcile" },
    { ...target, action: "approve", packet: new Uint8Array(4097) },
    { ...target, action: "approve", packet: new Uint8Array(0) },
    { ...target, action: "approve", packet: "00" },
    { ...target, action: "execute" },
  ])
    await expect(sdk.workflow(request as WorkflowRequest)).rejects.toMatchObject({
      kind: "invalid",
    });
  await expect(sdk.workflow(dispatch, { timeoutMs: 15001 })).rejects.toMatchObject({
    kind: "invalid",
  });
  await expect(sdk.workflow(dispatch, { signal: AbortSignal.abort() })).rejects.toMatchObject({
    kind: "cancelled",
  });
  expect(spawn).not.toHaveBeenCalled();
});

test("rejects mixed phases, altered operation IDs, duplicate keys and invalid reply bytes", async () => {
  for (const body of [
    line({ ...queued, operation: "a".repeat(64) }),
    line({ ...queued, binding: "untrusted" }),
    line({ ...queued, phase: "pending_approval" }),
    line({ ...queued, phase: "failed" }),
    line({ ...queued, reply: "ff" }),
    line({ ...queued, extra: true }),
    line(queued).replace("{", '{"phase":"uncertain",'),
    line(queued) + line(queued),
    ...["", "0", "AA", "xx", "00".repeat(16385)].map((reply) =>
      line({ ...queued, phase: "completed", reply }),
    ),
  ]) {
    const { close } = transport();
    const pending = sdk.workflow(status);
    close(body);
    await expect(pending).rejects.toMatchObject({ kind: "protocol" });
    await expect(pending).rejects.not.toBeInstanceOf(UnconfirmedMutationError);
  }
});

test("lost dispatch replies and failed packet writes never leak payloads or retry", async () => {
  const marker = "sensitive-marker";
  for (const reason of ["malformed", "stderr", "pipe"]) {
    const { close, child } = transport(reason === "pipe");
    const pending = sdk.workflow(
      reason === "pipe" ? { ...target, action: "submit", packet: Buffer.from(marker) } : dispatch,
    );
    if (reason === "pipe") child.stdin?.emit("error", new Error(marker));
    if (reason === "malformed") close(line({ ...queued, operation: "b".repeat(64) }));
    else close("", marker, 1);
    const error = await pending.catch((err: unknown) => err);
    expect(error).toBeInstanceOf(UnconfirmedMutationError);
    expect(error).toMatchObject({ operationId: operation, outcome: "unknown" });
    expect(JSON.stringify(error) + String(error)).not.toContain(marker);
  }
  expect(spawn).toHaveBeenCalledTimes(3);
});

test("maps an explicit control denial separately from an interrupted dispatch", async () => {
  const { close } = transport();
  const denied = sdk.workflow(dispatch);
  close("", "control request denied\n", 1);
  await expect(denied).rejects.toMatchObject({ kind: "denied" });
  await expect(denied).rejects.not.toBeInstanceOf(UnconfirmedMutationError);
  vi.useFakeTimers();
  for (const kind of ["cancelled", "timeout"]) {
    const controller = new AbortController();
    const interrupted = transport();
    const pending = sdk.workflow(dispatch, { signal: controller.signal, timeoutMs: 1000 });
    if (kind === "cancelled") controller.abort();
    else vi.advanceTimersByTime(1000);
    expect(interrupted.child.kill).toHaveBeenCalledExactlyOnceWith("SIGTERM");
    vi.advanceTimersByTime(500);
    expect(interrupted.child.kill).toHaveBeenLastCalledWith("SIGKILL");
    interrupted.close(line(queued));
    await expect(pending).rejects.toMatchObject({
      kind,
      operationId: operation,
      outcome: "unknown",
    });
  }
});
