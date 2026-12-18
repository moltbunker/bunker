import { createHash } from "node:crypto";
import {
  type Stats,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
} from "node:fs";
import { createRequire } from "node:module";
import { Socket } from "node:net";
import { isAbsolute, join, resolve } from "node:path";
import type { Connection } from "@bunker/schemas";

export class ControlError extends Error {
  constructor(
    readonly state:
      | Extract<Connection["state"], "incompatible" | "unavailable" | "timeout" | "denied" | "native">
      | "cancelled",
  ) {
    super(state);
  }
}

function uid() {
  if (!process.geteuid) throw new ControlError("native");
  return process.geteuid();
}

function check(st: Stats, kind: "directory" | "socket" | "key") {
  const validType =
    kind === "directory"
      ? st.isDirectory()
      : kind === "socket"
        ? st.isSocket()
        : st.isFile() && st.size === 32;
  if (
    !validType ||
    st.uid !== uid() ||
    (st.mode & 0o7777) !== (kind === "directory" ? 0o700 : 0o600) ||
    (kind !== "directory" && st.nlink !== 1)
  )
    throw new ControlError("denied");
}

export function endpoint(selected: string) {
  if (
    !isAbsolute(selected) ||
    selected.includes("\0") ||
    selected.includes("\uFFFD") ||
    resolve(selected) !== selected ||
    Buffer.from(selected).toString() !== selected
  )
    throw new ControlError("denied");
  check(lstatSync(selected), "directory");
  const dir = realpathSync.native(selected);
  check(lstatSync(dir), "directory");
  const profile = createHash("sha256").update(dir).digest("hex");
  let socket = join(dir, "control.sock");
  if (Buffer.byteLength(socket) > 102) {
    const temp = realpathSync.native("/tmp");
    const st = lstatSync(temp);
    if (!st.isDirectory() || st.uid !== 0 || !(st.mode & 0o1000)) throw new ControlError("denied");
    const short = join(temp, `bunker-${uid()}-${profile.slice(0, 32)}`);
    check(lstatSync(short), "directory");
    socket = join(short, "control.sock");
  }
  check(lstatSync(socket), "socket");
  return { dir, profile, socket };
}

export function readCredential(dir: string, role: "desktop" | "lifecycle"): Buffer {
  check(lstatSync(dir), "directory");
  const path = join(dir, role === "desktop" ? "control-desktop.key" : "control-lifecycle.key");
  const st = lstatSync(path);
  check(st, "key");
  const fd = openSync(
    path,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK | constants.O_NOCTTY,
  );
  const bytes = Buffer.alloc(32);
  try {
    try {
      const current = fstatSync(fd);
      check(current, "key");
      if (
        current.dev !== st.dev ||
        current.ino !== st.ino ||
        readSync(fd, bytes) !== bytes.length ||
        !bytes.some(Boolean)
      )
        throw new ControlError("denied");
    } finally {
      closeSync(fd);
    }
    return bytes;
  } catch (error) {
    bytes.fill(0);
    throw error;
  }
}

// Never fall back to an unchecked net.connect or to TCP.
export function connectPeer(socket: string) {
  let native: { connectPeer(path: string): number };
  try {
    native = createRequire(__filename)(join(__dirname, "../native/control-peer.node"));
    if (typeof native.connectPeer !== "function") throw new ControlError("native");
  } catch {
    throw new ControlError("native");
  }
  let fd: number;
  try {
    fd = native.connectPeer(socket);
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "DENIED")
      throw new ControlError("denied");
    throw new ControlError("unavailable");
  }
  try {
    return new Socket({ fd, readable: true, writable: true });
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}
