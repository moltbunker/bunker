// Test the production archive or build into a fresh directory without
// touching the app under development. The Electron host has its own home.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildDesktop } from "../build.mjs";

assert.equal(process.platform, "darwin");
assert(process.getuid() && process.argv.length === 3, "Pass your local bunker binary or Bunker.app");
const input = resolve(process.argv[2]);
assert.equal(realpathSync(input), input);
const root = fileURLToPath(new URL("../", import.meta.url));
const dir = mkdtempSync(join(root, "../../.build/creations-window-"));
const data = join(dir, "electron");
mkdirSync(data, { mode: 0o700 });
const bundle = basename(input) === "Bunker.app";
const port = process.env.BUNKER_CREATIONS_PORT || "4350";
const origin = process.env.BUNKER_CREATIONS_ORIGIN;
const deployment = process.env.BUNKER_CREATIONS_DEPLOYMENT;
const direct = {};
if (origin !== undefined || deployment !== undefined) {
  assert(origin === "http://127.0.0.1:14532", "V3 checks require the local rehearsal service");
  assert(/^0x(?!0{64}$)[0-9a-f]{64}$/.test(deployment), "Set the local deployment digest");
  direct.BUNKER_CREATIONS_ORIGIN = origin;
  direct.BUNKER_CREATIONS_DEPLOYMENT = deployment;
}
const account = process.env.BUNKER_TEST_CREATOR || "";
const legacy = process.env.BUNKER_TEST_LEGACY_LAUNCHER || "";
assert(port === "4350" || port === "4310" || port === "14310");
if (legacy) {
  assert.equal(legacy, "1");
  assert.equal(port, "4310", "Only the previous local installation needs manual entry");
}
if (account) {
  assert.equal(port, "14310", "Use the isolated market for populated tests");
  assert.match(account, /^0x[0-9a-fA-F]{40}$/);
}
const resources = bundle ? join(input, "Contents/Resources") : dir;
if (!bundle) {
  assert.equal(basename(input), "bunker");
  const st = lstatSync(input);
  assert(st.isFile() && st.uid === process.getuid() && (st.mode & 0o7122) === 0o100 && st.size <= 128 << 20);
  mkdirSync(join(dir, "bin"), { mode: 0o700 });
  const cli = join(dir, "bin/bunker");
  copyFileSync(input, cli);
  const digest = createHash("sha256").update(readFileSync(cli)).digest("hex");
  await buildDesktop("", "", "", digest, join(dir, ".vite"));
}
writeFileSync(join(dir, "package.json"), JSON.stringify({
  name: "bunker-creations-test", version: "0.1.0", main: "creations.cjs",
}));
copyFileSync(join(root, "tests/creations.cjs"), join(dir, "creations.cjs"));
console.log("Testing", bundle ? "packaged archive" : "development build", dir);
execFileSync(join(root, ".vite/electron-test/Electron.app/Contents/MacOS/Electron"),
  [`--user-data-dir=${data}`, "--disable-background-networking", "--disable-component-update", dir, `--profile=${join(dir, "local-node")}`],
  {
    env: { HOME: dir, TMPDIR: dir, XDG_CONFIG_HOME: data, XDG_CACHE_HOME: data, BUNKER_TEST_RESOURCES: resources,
      BUNKER_CREATIONS_PORT: port, BUNKER_TEST_CREATOR: account, BUNKER_TEST_LEGACY_LAUNCHER: legacy, ...direct },
    timeout: 60000, stdio: "inherit",
  });
