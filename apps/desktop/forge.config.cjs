const { execFileSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { mkdirSync, readFileSync, realpathSync } = require("node:fs");
const { basename, dirname, join, resolve } = require("node:path");

// The Mac build stages a verified Electron ZIP and just the native payload
// in a new private build directory. Never package the general .build/bin.
const stage = process.env.BUNKER_MAC_STAGE;
if (
  stage !== undefined &&
  (process.platform !== "darwin" ||
    process.arch !== "arm64" ||
    dirname(stage) !== resolve(__dirname, "../../.build/mac-app") ||
    !/^run-[a-zA-Z0-9_-]{8}$/.test(basename(stage)) ||
    realpathSync(stage) !== stage)
) {
  throw new Error("Invalid Mac staging directory");
}

// Electron Packager visits the root first. Every runtime dependency except
// Electron and Node built-ins is bundled, so no modules or source files ship.
const bundledPaths = new Set([
  "",
  "/",
  "/package.json",
  "/.vite",
  "/.vite/build",
  "/.vite/build/main.cjs",
  "/.vite/build/preload.cjs",
  "/.vite/native",
  "/.vite/native/control-peer.node",
  "/.vite/renderer",
  "/.vite/renderer/index.html",
  "/.vite/renderer/assets",
  "/.vite/renderer/assets/moltbot_head-2110a461d916.png",
]);

module.exports = {
  ...(stage && { outDir: join(stage, "out") }),
  packagerConfig: {
    ...(stage && {
      name: "Bunker",
      icon: join(stage, "Bunker.icns"),
      appBundleId: "dev.moltbunker.bunker.local",
      electronZipDir: stage,
      extraResource: [join(stage, "bin")],
      overwrite: false,
    }),
    // ASAR matches a basename even underneath the hidden .vite directory.
    asar: { unpack: "control-peer.node" },
    executableName: "bunker-desktop",
    prune: false,
    ignore: (path) =>
      !bundledPaths.has(path) &&
      !/^\/\.vite\/renderer\/assets\/[a-zA-Z0-9_-]+\.(?:css|js)$/.test(path) &&
      !/^\/\.vite\/renderer\/assets\/moltbot-[a-zA-Z0-9_-]{8}\.svg$/.test(path),
  },
  hooks: {
    generateAssets: async () => {
      const { buildDesktop } = await import("./build.mjs");
      const digest = (binary) => stage
        ? createHash("sha256").update(readFileSync(join(stage, "bin", binary))).digest("hex")
        : "";
      await buildDesktop(digest("bunkerd"), digest("bunker-worker"), digest("bunker-validator"), digest("bunker"));
      if (stage) {
        const icons = join(stage, "Bunker.iconset");
        mkdirSync(icons, { mode: 0o700 });
        execFileSync("/usr/bin/swift", [
          "-module-cache-path", join(stage, "swift-cache"),
          join(__dirname, "native/app-icon.swift"),
          join(__dirname, ".vite/renderer/assets/moltbot_head-2110a461d916.png"), icons,
        ]);
        execFileSync("/usr/bin/iconutil", ["-c", "icns", icons, "-o", join(stage, "Bunker.icns")]);
      }
      const { buildNative } = await import("./native/build.mjs");
      buildNative();
    },
  },
};
