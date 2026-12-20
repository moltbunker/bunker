// Build an isolated Electron test client. No fixture imports enter the app.
import { build } from "vite";
import { builtinModules, createRequire } from "node:module";
import { copyFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildMainEntry } from "../../../apps/desktop/build.mjs";

const root = dirname(fileURLToPath(import.meta.url));
const desktop = resolve(root, "../../../apps/desktop");
const out = resolve(root, "../../../.build/desktop-test");
const resolver = createRequire(join(desktop, "package.json"));
const common = {
  root, configFile: false, publicDir: false, envDir: false, logLevel: "error",
  resolve: {
    alias: ["react/jsx-runtime", "react-dom/client", "react", "@bunker/ui/theme.css", "@bunker/ui/style.css", "@bufbuild/protobuf"]
      .map(name => ({ find: new RegExp(`^${name}$`), replacement: resolver.resolve(name) })),
  },
};
await build({
  ...common, base: "./", build: { outDir: join(out, "ui"), emptyOutDir: true, target: "es2023" },
});
await build({
  ...common,
  plugins: [{
    name: "docker-transport", enforce: "pre",
    resolveId(id, importer) {
      // The daemon lives inside Docker. Keep credentials inside that container.
      if (importer?.startsWith(join(desktop, "src/control/")) && (id === "./grpc" || id === "./client"))
        return join(root, "transport.mjs");
    },
  }],
  build: {
    outDir: join(out, "main"), emptyOutDir: true, minify: false, target: "node22",
    lib: { entry: join(root, "runner.mjs"), formats: ["cjs"], fileName: () => "runner.cjs" },
    rolldownOptions: { external: ["electron", ...builtinModules, /^node:/] },
  },
});
await buildMainEntry("preload", "src/preload.ts", join(out, "main"));
await copyFile(join(root, "provider.cjs"), join(out, "main/provider.cjs"));
