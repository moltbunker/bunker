import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { type BigIntStats, constants, lstatSync, realpathSync } from "node:fs";
import { open } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { ControlError, endpoint } from "./control/endpoint";
import { providerCall } from "./control/provider-control";
import { type ProviderCheck, providerResult } from "./provider-check";
import { type ProviderLimits, limitsResult, validChange } from "./provider-limits";

function deny(): never {
  throw new Error("Local node setup unavailable");
}

// Check every directory before trusting paths for a profile or an executable.
// As in the daemon, a sticky system temporary parent is permitted.
export function ownedDirectory(path: string) {
  const uid = process.geteuid?.();
  if (
    !uid ||
    !isAbsolute(path) ||
    path !== resolve(path) ||
    /[\p{Cc}\p{Cf}\uFFFD]/u.test(path) ||
    Buffer.from(path).toString() !== path ||
    realpathSync.native(path) !== path
  )
    deny();
  for (let dir = path; dir !== "/"; dir = dirname(dir)) {
    const st = lstatSync(dir);
    if (!st.isDirectory()) deny();
    if (dir === path) {
      if (st.uid !== uid || st.mode & 0o7022 || !(st.mode & 0o100)) deny();
    } else if (
      (st.uid !== uid && st.uid !== 0) ||
      (st.mode & 0o022 && !(st.uid === 0 && st.mode & 0o1000))
    )
      deny();
  }
  if (path === "/") deny();
  return uid;
}

// Only the daemon may create a missing profile or initialize its identity.
export function managedProfile(userData: string): string {
  const uid = ownedDirectory(userData);
  const profile = join(userData, "local-node");
  if (Buffer.byteLength(profile) >= 1024) deny();
  const st = lstatSync(profile, { throwIfNoEntry: false });
  if (st && (!st.isDirectory() || st.uid !== uid || (st.mode & 0o7777) !== 0o700)) deny();
  return profile;
}

function checkBinary(st: BigIntStats, uid: number, original?: BigIntStats) {
  if (
    !st.isFile() ||
    st.uid !== BigInt(uid) ||
    st.nlink !== 1n ||
    (st.mode & 0o7122n) !== 0o100n ||
    st.size <= 0n ||
    st.size > 128n << 20n ||
    (original &&
      (st.dev !== original.dev ||
        st.ino !== original.ino ||
        st.size !== original.size ||
        st.ctimeNs !== original.ctimeNs ||
        st.mtimeNs !== original.mtimeNs))
  )
    deny();
}

// Main calls this only after native consent. The packaged main supplies the
// digest. No renderer or mutable profile setting can choose the command.
export async function withDaemon<T>(
  resources: string,
  digest: string,
  signal: AbortSignal,
  launch: (path: string) => Promise<T>,
): Promise<T> {
  return withLocalTool(resources, "bunkerd", digest, signal, launch);
}

export async function withLocalTool<T>(
  resources: string,
  name: "bunker" | "bunkerd",
  digest: string,
  signal: AbortSignal,
  launch: (path: string) => Promise<T>,
): Promise<T> {
  signal.throwIfAborted();
  if (!validPin(digest)) deny();
  const uid = ownedDirectory(resources);
  const bin = join(resources, "bin");
  ownedDirectory(bin);
  const path = join(bin, name);
  const original = lstatSync(path, { bigint: true });
  checkBinary(original, uid);
  const fd = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    checkBinary(await fd.stat({ bigint: true }), uid, original);
    const hash = createHash("sha256");
    const buffer = Buffer.alloc(512 * 1024);
    for (let left = Number(original.size); left > 0; ) {
      signal.throwIfAborted();
      const { bytesRead } = await fd.read(buffer, 0, Math.min(buffer.length, left), null);
      if (!bytesRead) deny();
      hash.update(buffer.subarray(0, bytesRead));
      left -= bytesRead;
    }
    if (hash.digest("hex") !== digest) deny();
  } finally {
    await fd.close();
  }
  // No asynchronous gap between final checks and launch. The private local
  // account and OS are trusted. A successful spawn alone never means ready.
  ownedDirectory(bin);
  checkBinary(lstatSync(path, { bigint: true }), uid, original);
  signal.throwIfAborted();
  return launch(path);
}

function validPin(value: string) {
  return /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value);
}

export async function startLocalNode(
  resources: string,
  profile: string,
  digest: string,
  signal: AbortSignal,
  workerDigest?: string,
  storage?: string,
): Promise<void> {
  if (managedProfile(dirname(profile)) !== profile) deny();
  const args = ["run", "--profile", profile, "--desktop-lifecycle", "--desktop-review", "--agents"];
  if (workerDigest !== undefined) {
    if (!validPin(workerDigest)) deny();
    args.push("--desktop-paper-worker-sha256", workerDigest);
  }
  return withDaemon(resources, digest, signal, async (path) => {
    if (managedProfile(dirname(profile)) !== profile) deny();
    if (storage !== undefined) {
      ownedDirectory(storage);
      const source = `${storage.toLowerCase()}/`;
      const target = `${profile.toLowerCase()}/`;
      if (source.startsWith(target) || target.startsWith(source) ||
          (lstatSync(storage).mode & 0o7777) !== 0o700) deny();
      args.push("--storage-config", storage);
    }
    const child = spawn(path, args, {
      cwd: "/",
      detached: true,
      env: {},
      shell: false,
      stdio: "ignore",
    });
    await once(child, "spawn");
    child.unref();
  });
}

export async function checkLocalProvider(
  resources: string,
  profile: string,
  digest: string,
  signal: AbortSignal,
): Promise<ProviderCheck> {
  return viaProvider(resources, profile, digest, signal, async (path) => {
    try {
      return providerResult(await providerCall(path, signal, "check"));
    } catch (error) {
      if (error instanceof ControlError && error.state === "incompatible")
        return { state: "upgrade" };
      if (error instanceof ControlError && error.state === "timeout") return { state: "timeout" };
      return { state: "unknown" };
    }
  });
}

export function providerLimits(resources: string, profile: string, digest: string): ProviderLimits {
  return async (signal, change) => {
    if (change !== undefined && !validChange(change)) deny();
    return viaProvider(resources, profile, digest, signal, async (path) => {
      try {
        return limitsResult(
          await providerCall(path, signal, change ? "save" : "read", change),
          change,
        );
      } catch (error) {
        if (error instanceof ControlError && error.state === "incompatible")
          return { state: "upgrade" };
        return { state: "unknown" };
      }
    });
  };
}

function hasControlSocket(profile: string) {
  try {
    endpoint(profile);
    return true;
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return false;
    throw error;
  }
}

// Only a missing socket permits a verified maintenance boot. Authentication,
// compatibility and transport failures never switch targets or retry a call.
async function viaProvider<T>(
  resources: string,
  profile: string,
  digest: string,
  signal: AbortSignal,
  call: (path: string) => Promise<T>,
): Promise<T> {
  signal.throwIfAborted();
  if (managedProfile(dirname(profile)) !== profile) deny();
  if (hasControlSocket(profile)) return call(profile);
  return withDaemon(resources, digest, signal, async (path) => {
    if (managedProfile(dirname(profile)) !== profile) deny();
    if (hasControlSocket(profile)) return call(profile);
    const child = spawn(path, ["provider-control", "--profile", profile], {
      cwd: "/",
      env: {},
      shell: false,
      stdio: ["ignore", "pipe", "ignore"],
    });
    // The bootstrap pipe carries just the fresh daemon endpoint. The socket
    // and role credentials must still pass the normal control client checks.
    const timeout = AbortSignal.timeout(5000);
    const startup = AbortSignal.any([signal, timeout]);
    try {
      const target = await new Promise<string>((resolve, reject) => {
        let line = "";
        const fail = () => reject(new ControlError("unavailable"));
        const cancel = () => reject(new ControlError(signal.aborted ? "cancelled" : "timeout"));
        startup.addEventListener("abort", cancel, { once: true });
        child.once("error", fail);
        child.stdout.once("error", fail);
        child.stdout.once("end", fail);
        child.stdout.on("data", (chunk: Buffer) => {
          if (chunk.length + line.length > 64) return fail();
          line += chunk.toString("latin1");
          if (!line.includes("\n")) return;
          if (!/^\/(?:private\/)?tmp\/bunker-maint-[0-9]{1,10}\n$/.test(line)) return fail();
          startup.removeEventListener("abort", cancel);
          resolve(line.slice(0, -1));
        });
      });
      signal.throwIfAborted();
      return await call(target);
    } finally {
      // The one-shot daemon handles SIGTERM and removes its temporary state.
      if (child.exitCode === null && !child.killed) child.kill("SIGTERM");
    }
  });
}
