import { type BigIntStats, constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { extname, isAbsolute, resolve } from "node:path";
import { type BrowserWindow, type IpcMainInvokeEvent, type Session, dialog } from "electron";
import { entryURL, origin } from "./assets";
import {
  type DeveloperFile,
  type DeveloperKind,
  developerByteLimit,
  developerExtensions,
  developerReply,
  isDeveloperKind,
} from "./bridge";

// Darwin sys/fcntl.h. Node exposes only O_NOFOLLOW, which checks the leaf.
const noFollowAny = 0x20000000;
const denied = { state: "denied" } as const;
const sensitiveName =
  /(?:^|[-_ .])(?:env|credentials?|secrets?|tokens?|passwords?|passwd|api[-_]?keys?|private[-_]?keys?|wallets?|vaults?|keychains?|id_rsa|id_ed25519)(?:$|[-_ .])/i;

function permittedName(path: string) {
  if (
    !isAbsolute(path) ||
    resolve(path) !== path ||
    Buffer.byteLength(path) >= 1024 ||
    /[\p{Cc}\p{Cf}\p{Cs}\uFFFD\\]/u.test(path) ||
    !/^\/(?:Users\/|private\/(?:tmp|var\/folders)\/)/.test(path)
  )
    return false;
  return path
    .normalize("NFKC")
    .split("/")
    .every(
      (part) =>
        !part.startsWith(".") &&
        !/\.asar$/i.test(part) &&
        !/^(?:Library|CloudStorage|Mobile Documents|Dropbox|OneDrive|Google Drive)(?:$|[ -])/i.test(
          part,
        ) &&
        !sensitiveName.test(part),
    );
}

function allowedFile(info: BigIntStats, uid: bigint, dev: bigint, kind: DeveloperKind) {
  const permissions = kind === "source" ? 0o644n : 0o600n;
  return (
    info.isFile() &&
    info.uid === uid &&
    info.dev === dev &&
    info.nlink === 1n &&
    (info.mode & 0o7777n & ~permissions) === 0n &&
    (info.mode & 0o400n) !== 0n &&
    info.size <= BigInt(developerByteLimit[kind])
  );
}

async function selectedFile(
  path: string,
  kind: DeveloperKind,
  signal: AbortSignal,
): Promise<DeveloperFile> {
  const user = process.geteuid?.();
  if (!user || !permittedName(path)) return denied;
  const extension = developerExtensions[kind].find((item) => extname(path) === `.${item}`);
  if (!extension) return denied;
  const uid = BigInt(user);
  const { dev } = await lstat("/System/Volumes/Data", { bigint: true });
  let directory = "";
  for (const part of path.split("/").slice(1, -1)) {
    signal.throwIfAborted();
    directory += `/${part}`;
    const info = await lstat(directory, { bigint: true });
    if (
      !info.isDirectory() ||
      info.dev !== dev ||
      (info.uid !== uid && info.uid !== 0n) ||
      (info.mode & 0o022n && !(info.uid === 0n && info.mode & 0o1000n))
    )
      return denied;
  }
  const initial = await lstat(path, { bigint: true });
  if (!allowedFile(initial, uid, dev, kind)) return denied;
  const unchanged = (info: BigIntStats) =>
    allowedFile(info, uid, dev, kind) &&
    info.ino === initial.ino &&
    info.size === initial.size &&
    info.ctimeNs === initial.ctimeNs &&
    info.mtimeNs === initial.mtimeNs;
  signal.throwIfAborted();
  const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK | noFollowAny);
  try {
    if (!unchanged(await file.stat({ bigint: true }))) return denied;
    // Read one byte past the original size to detect growth. The buffer
    // never grows with a writer and a short read cannot deliver a prefix.
    const bytes = Buffer.alloc(Number(initial.size) + 1);
    let offset = 0;
    while (offset < bytes.length) {
      signal.throwIfAborted();
      const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    if (
      offset !== bytes.length - 1 ||
      !unchanged(await file.stat({ bigint: true })) ||
      !unchanged(await lstat(path, { bigint: true }))
    )
      return denied;
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, offset));
    if (
      /-----BEGIN [^\r\n]{0,80}PRIVATE KEY-----|^[ \t]*(?:api[_-]?key|password|authorization|access[_-]?token|client[_-]?secret)[ \t]*[:=]/im.test(
        text,
      )
    )
      return denied;
    return developerReply(kind, { state: "opened", kind, extension, text });
  } finally {
    await file.close();
  }
}

export function createDeveloperHandler(active: () => BrowserWindow | undefined, session: Session) {
  let pending: AbortController | undefined;
  const starts: number[] = [];

  async function handle(event: IpcMainInvokeEvent, ...args: unknown[]): Promise<DeveloperFile> {
    try {
      if (process.platform !== "darwin" || args.length !== 1 || !isDeveloperKind(args[0]))
        return denied;
      const kind = args[0];
      const window = active();
      const { sender, senderFrame: frame } = event;
      if (!window || !frame) return denied;
      const current = () =>
        active() === window &&
        !window.isDestroyed() &&
        window.isVisible() &&
        window.isFocused() &&
        sender === window.webContents &&
        !sender.isDestroyed() &&
        sender.session === session &&
        !sender.isLoadingMainFrame() &&
        frame === sender.mainFrame &&
        !frame.detached &&
        frame.origin === origin &&
        frame.url === entryURL;
      if (!current()) return denied;
      const now = performance.now();
      while (starts[0] !== undefined && now - starts[0] >= 60_000) starts.shift();
      if (pending || starts.length >= 12) return { state: "busy" };
      starts.push(now);
      pending = new AbortController();
      const { signal } = pending;
      try {
        const label = kind === "source" ? "source file" : "redacted log";
        const selection = await dialog.showOpenDialog(window, {
          title: `Open ${label}`,
          buttonLabel: "View in Bunker",
          message: `Choose one public ${label} to view locally. Leave out credentials and private data.`,
          properties: ["openFile", "noResolveAliases", "dontAddToRecent"],
          filters: [{ name: label, extensions: [...developerExtensions[kind]] }],
        });
        if (signal.aborted || !current() || !Array.isArray(selection.filePaths)) return denied;
        const { canceled, filePaths } = selection;
        if (canceled === true && !filePaths.length) return { state: "cancelled" };
        if (canceled !== false || filePaths.length !== 1 || typeof filePaths[0] !== "string")
          return denied;
        const read = AbortSignal.any([signal, AbortSignal.timeout(3000)]);
        const result = await selectedFile(filePaths[0], kind, read);
        return !read.aborted && current() ? result : denied;
      } finally {
        pending = undefined;
      }
    } catch {
      // Neither native dialog errors nor local paths cross the sandbox.
      return denied;
    }
  }
  return { handle, cancel: () => pending?.abort() };
}
