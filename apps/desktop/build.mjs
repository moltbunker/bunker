import { createHash } from "node:crypto";
import { constants, closeSync, fstatSync, openSync, readFileSync, readSync } from "node:fs";
import { builtinModules } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";

const root = dirname(fileURLToPath(import.meta.url));
const publicPlan = resolve(root, "../../paper-index.yaml");

// An edited workspace manifest must never become part of a desktop bundle.
export function exampleModule(bytes) {
  const expected = "96a1b2e92b05d9b6753e8ddcb873d75063e2e27c96da1fa52a94655d1f5b2a7d";
  if (createHash("sha256").update(bytes).digest("hex") !== expected) {
    throw new Error("Unreviewed desktop example");
  }
  return `export default ${JSON.stringify(bytes.toString("utf8"))};`;
}

function readExample() {
  const file = openSync(
    publicPlan,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const info = fstatSync(file);
    if (!info.isFile() || info.size > 8192) throw new Error("Invalid desktop example");
    const bytes = Buffer.alloc(info.size);
    if (readSync(file, bytes) !== info.size) throw new Error("Incomplete desktop example");
    return exampleModule(bytes);
  } finally {
    closeSync(file);
  }
}

export function rendererBoundary() {
  return {
    name: "renderer-boundary",
    enforce: "pre",
    resolveId(id, importer) {
      if (id.endsWith("?raw")) {
        if (importer && resolve(dirname(importer), id.slice(0, -4)) === publicPlan) {
          return "\0bunker:example";
        }
        this.error("Unexpected raw renderer import");
      }
      if (
        id === "electron" ||
        id.startsWith("electron/") ||
        id.startsWith("node:") ||
        builtinModules.includes(id)
      ) {
        this.error(`Privileged import in renderer: ${id}`);
      }
    },
    load(id) {
      if (id === "\0bunker:example") return readExample();
    },
  };
}

// Attach the local per-document nonce only at the two pinned viewer
// libraries' stylesheet factories. Preserve the renderer's strict CSP.
export function viewerStyles() {
  return {
    name: "bunker-viewer-styles",
    enforce: "pre",
    transform(code, id) {
      const monaco = id.endsWith("/monaco-editor/esm/vs/base/browser/domStylesheets.js");
      const xterm = id.endsWith("/@xterm/xterm/lib/xterm.mjs");
      if (!monaco && !xterm) return;
      const style = /(?:document|\w+\.mainDocument|this\._document)\.createElement\((?:'style'|"style")\)/g;
      if (code.match(style)?.length !== (monaco ? 1 : 3))
        this.error("Review changed desktop viewer stylesheet sources");
      return code.replace(style,
        'Object.assign($&, { nonce: document.querySelector("meta[name=bunker-style]").content })');
    },
  };
}

const common = { configFile: false, root, envDir: false, publicDir: false };
export async function buildMainEntry(name, entry, outDir, daemonDigest = "", workerDigest = "", validatorDigest = "", cliDigest = "") {
  await build({
    ...common,
    define: {
      __BUNKER_DAEMON_SHA256__: JSON.stringify(daemonDigest),
      __BUNKER_WORKER_SHA256__: JSON.stringify(workerDigest),
      __BUNKER_VALIDATOR_SHA256__: JSON.stringify(validatorDigest),
      __BUNKER_CLI_SHA256__: JSON.stringify(cliDigest),
    },
    build: {
      outDir,
      emptyOutDir: name !== "preload",
      minify: false,
      target: "node22",
      lib: { entry, formats: ["cjs"], fileName: () => `${name}.cjs` },
      rolldownOptions: { external: ["electron", ...builtinModules, /^node:/] },
    },
  });
}

// Forge and the headless build use the same local-only production assets.
export async function buildDesktop(daemonDigest = "", workerDigest = "", validatorDigest = "", cliDigest = "", outDir = ".vite") {
  for (const name of ["main", "preload"]) {
    await buildMainEntry(name, `src/${name}.ts`, join(outDir, "build"),
      name === "main" ? daemonDigest : "", name === "main" ? workerDigest : "",
      name === "main" ? validatorDigest : "", name === "main" ? cliDigest : "");
  }
  await build({
    ...common,
    base: "./",
    define: { __BUNKER_VERSION__: JSON.stringify(JSON.parse(readFileSync(join(root, "package.json"), "utf8")).version) },
    plugins: [rendererBoundary(), viewerStyles()],
    build: {
      outDir: join(outDir, "renderer"),
      target: "es2023",
      rolldownOptions: {
        output: {
          assetFileNames(asset) {
            if (!asset.names.includes("moltbot_head.png")) return "assets/[name]-[hash][extname]";
            const sha = createHash("sha256").update(asset.source).digest("hex");
            if (sha !== "2110a461d9161671bdd82b9aaa59657880bf35efc83ecccbe6c344225fb40ba8") {
              throw new Error("Unreviewed desktop brand asset");
            }
            return "assets/moltbot_head-2110a461d916.png";
          },
        },
      },
    },
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await buildDesktop();
}
