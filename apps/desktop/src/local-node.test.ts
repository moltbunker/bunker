import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import {
  chmodSync,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { ControlError, endpoint } from "./control/endpoint";
import { checkLocalProvider, managedProfile, providerLimits, startLocalNode } from "./local-node";

const { spawn, providerCall } = vi.hoisted(() => ({
  spawn: vi.fn(),
  providerCall: vi.fn(),
}));
vi.mock("node:child_process", () => ({ spawn }));
vi.mock("./control/provider-control", () => ({ providerCall }));
vi.mock("./control/endpoint", async (original) => {
  const actual = await original<typeof import("./control/endpoint")>();
  return { ...actual, endpoint: vi.fn(actual.endpoint) };
});

let resources: string;
let data: string;
let profile: string;
let binary: string;
const digest = createHash("sha256").update("test-daemon").digest("hex");
const launch = (signal = new AbortController().signal) =>
  startLocalNode(resources, profile, digest, signal);

beforeEach(() => {
  spawn.mockReset();
  providerCall.mockReset();
  vi.mocked(endpoint).mockReset();
  resources = mkdtempSync(join(realpathSync.native("/tmp"), "bunker-launch-"));
  data = join(resources, "user data");
  profile = join(data, "local-node");
  binary = join(resources, "bin/bunkerd");
  mkdirSync(data, 0o755);
  mkdirSync(join(resources, "bin"), 0o700);
  writeFileSync(binary, "test-daemon", { mode: 0o755 });
});

const temporary = "/private/tmp/bunker-maint-1234";

function bootstrap(line = `${temporary}\n`) {
  const child = Object.assign(new EventEmitter(), {
    stdout: new PassThrough(),
    exitCode: null,
    kill: vi.fn(),
  });
  spawn.mockImplementationOnce(() => {
    queueMicrotask(() => {
      child.stdout.write(line.slice(0, 5));
      child.stdout.end(line.slice(5));
    });
    return child;
  });
  return child;
}

test("offline boot pins only the profile and daemon, all decisions go over RPC", async () => {
  const limits = providerLimits(resources, profile, digest);
  const signal = new AbortController().signal;
  const revision = "a".repeat(64);
  const read = bootstrap();
  bootstrap();
  bootstrap();
  providerCall
    .mockResolvedValueOnce({
      action: "read",
      state: "ready",
      preset: "local",
      revision,
      storageBytes: 0n,
    })
    .mockResolvedValueOnce({
      action: "save",
      state: "ready",
      preset: "standard",
      revision: "b".repeat(64),
      storageBytes: 0n,
    })
    .mockResolvedValueOnce({
      action: "check",
      state: "passed",
      storageBytes: 29083n,
    });
  expect(await limits(signal)).toEqual({
    state: "ready",
    preset: "local",
    revision,
  });
  expect(read.kill).toHaveBeenCalledWith("SIGTERM");
  const change = { preset: "standard", revision } as const;
  expect((await limits(signal, change)).state).toBe("ready");
  expect(await checkLocalProvider(resources, profile, digest, signal)).toEqual({
    state: "passed",
    storageBytes: 29083,
  });
  expect(providerCall.mock.calls).toEqual([
    [temporary, signal, "read", undefined],
    [temporary, signal, "save", change],
    [temporary, signal, "check"],
  ]);
  for (const args of spawn.mock.calls)
    expect(args).toEqual([
      binary,
      ["provider-control", "--profile", profile],
      {
        cwd: "/",
        env: {},
        shell: false,
        stdio: ["ignore", "pipe", "ignore"],
      },
    ]);
  await expect(limits(signal, { preset: "local", revision: "--profile" })).rejects.toThrow();
  await expect(providerLimits(resources, data, digest)(signal)).rejects.toThrow();
  writeFileSync(binary, "replaced");
  await expect(limits(signal)).rejects.toThrow();
  expect(spawn).toHaveBeenCalledTimes(3);
  expect(existsSync(profile)).toBe(false);
});

test("an unsupported active node never triggers an alternate daemon or a retry", async () => {
  vi.mocked(endpoint).mockReturnValue({
    dir: profile,
    profile: "local",
    socket: "socket",
  });
  const signal = new AbortController().signal;
  providerCall.mockRejectedValue(new ControlError("incompatible"));
  expect(await providerLimits(resources, profile, digest)(signal)).toEqual({
    state: "upgrade",
  });
  expect(await checkLocalProvider(resources, profile, digest, signal)).toEqual({
    state: "upgrade",
  });
  providerCall.mockRejectedValueOnce(new ControlError("unavailable"));
  expect(
    await providerLimits(
      resources,
      profile,
      digest,
    )(signal, { preset: "paused", revision: "a".repeat(64) }),
  ).toEqual({ state: "unknown" });
  expect(providerCall).toHaveBeenCalledTimes(3);
  expect(providerCall.mock.calls.every(([dir]) => dir === profile)).toBe(true);
  expect(spawn).not.toHaveBeenCalled();
});

test("a malformed maintenance endpoint or unsafe socket cannot authorize any action", async () => {
  const signal = new AbortController().signal;
  const limits = providerLimits(resources, profile, digest);
  for (const line of ["private-marker\n", `${temporary}\nextra`, "x".repeat(65), ""]) {
    const child = bootstrap(line);
    await expect(limits(signal)).rejects.toThrow("unavailable");
    expect(child.kill).toHaveBeenCalledOnce();
  }
  vi.mocked(endpoint).mockImplementationOnce(() => {
    throw new ControlError("denied");
  });
  await expect(limits(signal)).rejects.toThrow("denied");
  expect(spawn).toHaveBeenCalledTimes(4);
  expect(providerCall).not.toHaveBeenCalled();
});

test("cancelling a boot that has not announced a socket stops the child", async () => {
  const controller = new AbortController();
  const child = Object.assign(new EventEmitter(), {
    stdout: new PassThrough(),
    exitCode: null,
    kill: vi.fn(),
  });
  spawn.mockImplementationOnce(() => {
    queueMicrotask(() => controller.abort());
    return child;
  });
  await expect(providerLimits(resources, profile, digest)(controller.signal)).rejects.toThrow(
    "cancelled",
  );
  expect(child.kill).toHaveBeenCalledOnce();
  expect(providerCall).not.toHaveBeenCalled();
});

afterEach(() => {
  rmSync(resources, { recursive: true, force: true });
});

test("selects just the fixed profile and leaves creation to the daemon", () => {
  expect(managedProfile(data)).toBe(profile);
  expect(existsSync(profile)).toBe(false);
  mkdirSync(profile, 0o700);
  expect(managedProfile(data)).toBe(profile);
  chmodSync(profile, 0o750);
  expect(() => managedProfile(data)).toThrow();
});

test("rejects aliases, untrusted parents and an existing profile link", () => {
  const alias = join(resources, "alias");
  symlinkSync(data, alias);
  for (const unsafe of [alias, ".", "/", `${data}/../user data`, `${data}\u0000`])
    expect(() => managedProfile(unsafe)).toThrow();
  symlinkSync(join(resources, "missing"), profile);
  expect(() => managedProfile(data)).toThrow();
  chmodSync(resources, 0o777);
  expect(() => managedProfile(join(resources, "bin"))).toThrow();
});

test("will not use another path or a substituted, linked or writable daemon", async () => {
  await expect(
    startLocalNode(resources, data, digest, new AbortController().signal),
  ).rejects.toThrow();
  await expect(
    startLocalNode(resources, profile, "invalid", new AbortController().signal),
  ).rejects.toThrow();
  chmodSync(binary, 0o775);
  await expect(launch()).rejects.toThrow();
  chmodSync(binary, 0o755);
  writeFileSync(binary, "test-change");
  await expect(launch()).rejects.toThrow();
  writeFileSync(binary, "test-daemon");
  linkSync(binary, join(resources, "other"));
  await expect(launch()).rejects.toThrow();
  expect(spawn).not.toHaveBeenCalled();
});

test("abort or profile replacement during the digest check prevents launch", async () => {
  const abort = new AbortController();
  const pending = launch(abort.signal);
  abort.abort();
  await expect(pending).rejects.toMatchObject({ name: "AbortError" });
  const next = launch();
  mkdirSync(profile, 0o700);
  chmodSync(profile, 0o755);
  await expect(next).rejects.toThrow();
  expect(spawn).not.toHaveBeenCalled();
});

test("launch is detached and scoped to the fixed node after a successful spawn", async () => {
  const child = Object.assign(new EventEmitter(), {
    unref: vi.fn(),
    kill: vi.fn(),
  });
  spawn.mockImplementationOnce(() => {
    queueMicrotask(() => child.emit("spawn"));
    return child;
  });
  const controller = new AbortController();
  await launch(controller.signal);
  controller.abort();
  expect(spawn).toHaveBeenCalledExactlyOnceWith(
    binary,
    ["run", "--profile", profile, "--desktop-lifecycle", "--desktop-review", "--agents"],
    { cwd: "/", detached: true, env: {}, shell: false, stdio: "ignore" },
  );
  expect(child.unref).toHaveBeenCalledOnce();
  expect(child.kill).not.toHaveBeenCalled();
});

test("failed launch propagates without retry", async () => {
  spawn.mockImplementationOnce(() => {
    const child = new EventEmitter();
    queueMicrotask(() => child.emit("error", new Error("spawn failed")));
    return child;
  });
  await expect(launch()).rejects.toThrow("spawn failed");
  expect(spawn).toHaveBeenCalledOnce();
});

test("managed storage startup accepts only a separate private configuration directory", async () => {
  const storage = join(data, "storage group");
  mkdirSync(storage, 0o700);
  mkdirSync(profile, 0o700);
  const alias = join(resources, "alias");
  symlinkSync(storage, alias);
  const run = (path: string) => startLocalNode(resources, profile, digest, new AbortController().signal, undefined, path);
  for (const path of [profile, data, alias, ".", join(storage, "missing")]) await expect(run(path)).rejects.toThrow();
  chmodSync(storage, 0o750);
  await expect(run(storage)).rejects.toThrow();
  expect(spawn).not.toHaveBeenCalled();
  chmodSync(storage, 0o700);
  const child = Object.assign(new EventEmitter(), { unref: vi.fn() });
  spawn.mockImplementationOnce(() => {
    queueMicrotask(() => child.emit("spawn"));
    return child;
  });
  await run(storage);
  expect(spawn.mock.calls[0]?.[1]).toEqual(["run", "--profile", profile, "--desktop-lifecycle",
    "--desktop-review", "--agents", "--storage-config", storage]);
});
