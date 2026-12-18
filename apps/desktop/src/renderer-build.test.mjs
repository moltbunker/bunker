import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import { expect, test } from "vitest";
import { exampleModule, rendererBoundary } from "../build.mjs";
import forge from "../forge.config.cjs";

test("Forge includes the root and runtime assets without shipping the workspace", () => {
  const { ignore } = forge.packagerConfig;
  for (const path of [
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
    "/.vite/renderer/assets/index-C382.js",
    "/.vite/renderer/assets/index-UVt.css",
    "/.vite/renderer/assets/moltbot_head-2110a461d916.png",
  ]) {
    expect(ignore(path)).toBe(false);
  }
  for (const path of [
    "/node_modules",
    "/src",
    "/forge.config.cjs",
    "/.env",
    "/.vite/debug",
    "/.vite/build/private.txt",
    "/.vite/test/client.cjs",
    "/.vite/native/other.node",
    "/.vite/renderer/assets/source.js.map",
    "/.vite/renderer/assets/other.png",
  ]) {
    expect(ignore(path)).toBe(true);
  }
});

async function bundleFixture(source) {
  const root = fileURLToPath(new URL("../", import.meta.url));
  const entry = resolve(root, "src/browser-fixture.ts");
  return build({
    root,
    publicDir: false,
    envDir: false,
    configFile: false,
    logLevel: "silent",
    plugins: [
      rendererBoundary(),
      {
        name: "browser-fixture",
        enforce: "pre",
        resolveId(id) {
          if (id === entry) return id;
        },
        load(id) {
          if (id === entry) return source;
        },
      },
    ],
    build: {
      write: false,
      lib: { entry, formats: ["es"], fileName: "fixture" },
    },
  });
}

test("all shared packages bundle for an ordinary browser", async () => {
  const bundles = await bundleFixture(`
    export { NodeConsole } from "@bunker/ui";
    export { usePlatformLabel } from "@bunker/hooks";
    export { nodeStatus } from "@bunker/schemas";
  `);
  const chunks = [bundles]
    .flat()
    .flatMap((bundle) => bundle.output.filter((entry) => entry.type === "chunk"));
  expect(chunks.length).toBeGreaterThan(0);
  for (const chunk of chunks) {
    expect(chunk.imports).toEqual([]);
    expect(chunk.dynamicImports).toEqual([]);
    expect(chunk.code).not.toContain("__vite-browser-external");
  }
}, 30_000);

test.each(["node:fs", "os", "electron", "electron/renderer"])(
  "rejects privileged renderer import %s",
  async (specifier) => {
    await expect(bundleFixture(`export * from "${specifier}";`)).rejects.toThrow(
      "Privileged import",
    );
  },
);

test("the renderer embeds only the pinned public deployment example", async () => {
  expect(() => exampleModule(Buffer.from("name: private\n"))).toThrow("Unreviewed");
  const built = await bundleFixture('export { default } from "../../../paper-index.yaml?raw";');
  const [bundle] = [built].flat();
  expect(bundle.output[0].code).toContain("name: paper-index");
  await expect(bundleFixture('export { default } from "./draft.yaml?raw";')).rejects.toThrow(
    "Unexpected raw",
  );
});
