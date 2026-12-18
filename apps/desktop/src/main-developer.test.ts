import { chmod, link, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { BrowserWindow, IpcMainInvokeEvent, OpenDialogReturnValue, Session } from "electron";
import { afterEach, expect, test, vi } from "vitest";
import { entryURL, origin } from "./assets";
import { createDeveloperHandler } from "./main-developer";

const picker = vi.hoisted(() => vi.fn<() => Promise<OpenDialogReturnValue>>());
vi.mock("electron", () => ({ dialog: { showOpenDialog: picker } }));
afterEach(() => {
  picker.mockReset();
});

function setup() {
  const session = {} as Session;
  const frame = { url: entryURL, origin, detached: false };
  const sender = {
    mainFrame: frame,
    session,
    isDestroyed: () => false,
    isLoadingMainFrame: () => false,
  };
  const isFocused = vi.fn(() => true);
  const window = {
    webContents: sender,
    isDestroyed: () => false,
    isVisible: () => true,
    isFocused,
  } as unknown as BrowserWindow;
  const event = { senderFrame: frame, sender } as unknown as IpcMainInvokeEvent;
  const { handle, cancel } = createDeveloperHandler(() => window, session);
  return { handle, cancel, window, event, sender, frame, isFocused };
}

const mac = test.runIf(process.platform === "darwin");
const denied = { state: "denied" };
const cancelled = { canceled: true, filePaths: [] };

mac("only a focused, committed main frame may choose one file", async () => {
  const { handle, cancel, window, event, sender, frame, isFocused } = setup();
  for (const args of [[], ["path.ts"], ["source", "path.ts"], [true], [{ kind: "output" }]])
    expect(await handle(event, ...args)).toEqual(denied);
  isFocused.mockReturnValueOnce(false);
  expect(await handle(event, "source")).toEqual(denied);
  frame.url = `${entryURL}#changed`;
  expect(await handle(event, "source")).toEqual(denied);
  frame.url = entryURL;
  sender.mainFrame = { ...frame };
  expect(await handle(event, "source")).toEqual(denied);
  sender.mainFrame = frame;
  expect(picker).not.toHaveBeenCalled();
  picker.mockResolvedValue(cancelled);
  const first = handle(event, "source");
  expect(await handle(event, "output")).toEqual({ state: "busy" });
  expect(await first).toEqual({ state: "cancelled" });
  expect(picker).toHaveBeenCalledExactlyOnceWith(
    window,
    expect.objectContaining({
      filters: [{ name: expect.any(String), extensions: ["rs", "ts", "wit", "yaml"] }],
      properties: ["openFile", "noResolveAliases", "dontAddToRecent"],
    }),
  );
  const second = handle(event, "output");
  cancel();
  expect(await second).toEqual(denied);
  const third = handle(event, "source");
  frame.detached = true;
  expect(await third).toEqual(denied);
  frame.detached = false;
  picker.mockRejectedValueOnce(new Error("private path"));
  expect(await handle(event, "source")).toEqual(denied);
  for (let i = 4; i < 12; i++)
    expect(await handle(event, "source")).toEqual({ state: "cancelled" });
  expect(await handle(event, "source")).toEqual({ state: "busy" });
  expect(picker).toHaveBeenCalledTimes(12);
});

mac("explicit local source or log is byte bounded and exposes neither path nor name", async (t) => {
  const root = await mkdtemp(join(await realpath(tmpdir()), "bunker-view-"));
  t.onTestFinished(() => rm(root, { force: true, recursive: true }));
  const { handle, event } = setup();
  const select = (name: string, kind = "source") => {
    picker.mockResolvedValueOnce({ canceled: false, filePaths: [join(root, name)] });
    return handle(event, kind);
  };
  const source = "é".repeat(65536);
  await writeFile(join(root, "agent.ts"), source, { mode: 0o644 });
  expect(await select("agent.ts")).toEqual({
    state: "opened",
    kind: "source",
    extension: "ts",
    text: source,
  });
  expect(await select("agent.ts", "output")).toEqual(denied);
  const log = "output\u001b]52;c;dGVzdA==\u0007";
  await writeFile(join(root, "job.log"), log, { mode: 0o600 });
  expect(await select("job.log", "output")).toEqual({
    state: "opened",
    kind: "output",
    extension: "log",
    text: log,
  });
  expect(await select("job.log")).toEqual(denied);
  await chmod(join(root, "job.log"), 0o644);
  expect(await select("job.log", "output")).toEqual(denied);
  await chmod(join(root, "job.log"), 0o600);
  await writeFile(join(root, "job.log"), "é".repeat(32769));
  expect(await select("job.log", "output")).toEqual(denied);
  for (const data of ["api_key: synthetic", "nul\0byte", Buffer.from([0xff]), `${source}x`]) {
    await writeFile(join(root, "bad.yaml"), data, { mode: 0o600 });
    expect(await select("bad.yaml")).toEqual(denied);
  }
});

mac("picker denies hidden, linked, unsafe or sensitive paths", async (t) => {
  const root = await mkdtemp(join(await realpath(tmpdir()), "bunker-view-"));
  t.onTestFinished(() => rm(root, { force: true, recursive: true }));
  const { handle, event } = setup();
  await mkdir(join(root, "real"));
  const source = join(root, "real", "public.rs");
  await writeFile(source, "source", { mode: 0o600 });
  await symlink(source, join(root, "link.rs"));
  await symlink(join(root, "real"), join(root, "alias"));
  const reject = async (name: string) => {
    picker.mockResolvedValueOnce({ canceled: false, filePaths: [join(root, name)] });
    expect(await handle(event, "source")).toEqual(denied);
  };
  for (const name of [".env.rs", "credentials.yaml", "wallet.ts"]) {
    await writeFile(join(root, name), "hidden", { mode: 0o600 });
    await reject(name);
  }
  await reject("link.rs");
  await reject("alias/public.rs");
  await chmod(source, 0o666);
  await reject("real/public.rs");
  await chmod(source, 0o600);
  await link(source, join(root, "duplicate.rs"));
  await reject("duplicate.rs");
});
