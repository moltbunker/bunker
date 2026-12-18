// Run with Node after building the desktop. No daemon or operator profile.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { cpSync, lstatSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

assert(process.platform === "darwin" && process.getuid() !== 0);
const root = fileURLToPath(new URL("../../", import.meta.url));
const vite = join(root, "apps/desktop/.vite");
const binary = join(vite, "electron-test/Electron.app/Contents/MacOS/Electron");
const work = mkdtempSync("/private/tmp/bunker-developer-");
const client = join(work, "client");
const data = join(work, "data");
try {
  for (const dir of [client, data]) mkdirSync(dir, { mode: 0o700 });
  writeFileSync(join(client, "package.json"), JSON.stringify({
    name: "bunker-developer-check", version: "0.1.0", main: "developer.cjs",
  }));
  cpSync(new URL("./developer.cjs", import.meta.url), join(client, "developer.cjs"));
  for (const part of ["build", "native", "renderer"]) {
    cpSync(join(vite, part), join(client, ".vite", part), { recursive: true });
  }
  const { stdout } = await promisify(execFile)(binary, [
    "--user-data-dir=" + data, "--disable-background-networking", "--disable-component-update", client,
  ], {
    env: { HOME: work, TMPDIR: work, XDG_CONFIG_HOME: data, XDG_CACHE_HOME: data },
    cwd: work, timeout: 35000, killSignal: "SIGKILL", maxBuffer: 32768,
  });
  assert(stdout.includes("BUNKER_DEVELOPER_OK"));
  const parent = join(root, ".build/desktop-review");
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const info = lstatSync(parent);
  assert(info.isDirectory() && info.uid === process.getuid() && (info.mode & 0o777) === 0o700);
  assert.equal(realpathSync.native(parent), parent);
  const dest = mkdtempSync(join(parent, "developer-"));
  for (const file of ["source.png", "output.png", "compact.png"]) {
    const shot = join(work, file);
    const stat = lstatSync(shot);
    assert(stat.isFile() && stat.nlink === 1 && stat.size > 0 && stat.size < 8 << 20);
    cpSync(shot, join(dest, file), { force: false, errorOnExist: true });
  }
  console.log("BUNKER_DEVELOPER_OK", dest);
} finally {
  rmSync(work, { recursive: true, force: true });
}
