import { createRequire } from "node:module";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import config from "./forge.config.cjs";

// Use the packaging API shipped with the pinned CLI. This app bundles all
// dependencies, so Forge needs no hoisted pnpm tree or copied node_modules.
const stage = process.env.BUNKER_MAC_STAGE;
if (!stage || config.packagerConfig.electronZipDir !== stage) {
  throw new Error("Run package_mac.py to stage local binaries and the verified Electron ZIP");
}
const require = createRequire(import.meta.url);
const cli = createRequire(require.resolve("@electron-forge/cli/package.json"));
const { api } = await import(pathToFileURL(cli.resolve("@electron-forge/core")));
const dir = fileURLToPath(new URL(".", import.meta.url));
const result = await api.package({
  dir,
  platform: "darwin",
  arch: "arm64",
  outDir: config.outDir,
});
if (result.length !== 1 || result[0].packagedPath !== join(config.outDir, "Bunker-darwin-arm64")) {
  throw new Error("Unexpected Forge output");
}
