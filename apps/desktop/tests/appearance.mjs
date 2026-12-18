import { execFileSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const dir = mkdtempSync(join(root, "../../.build/design-check-"));
console.log(dir);
const data = join(dir, "data");
mkdirSync(data, { mode: 0o700 });
writeFileSync(join(dir, "package.json"), JSON.stringify({
  name: "bunker-appearance", version: "0.1.0", main: "appearance.cjs",
}));
cpSync(join(root, "tests/appearance.cjs"), join(dir, "appearance.cjs"));
for (const part of ["build", "renderer", "native"]) {
  cpSync(join(root, ".vite", part), join(dir, ".vite", part), {recursive:true});
}
execFileSync(join(root, ".vite/electron-test/Electron.app/Contents/MacOS/Electron"),
  ["--user-data-dir=" + data, dir], {
    env: { HOME: dir, TMPDIR: dir, XDG_CONFIG_HOME: data, XDG_CACHE_HOME: data },
    timeout: 22000, stdio: "inherit",
  });
