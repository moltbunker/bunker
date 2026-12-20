// Exercise the real desktop broker, substituting a disposable pty for Terminal.app.
import { readFile, stat } from "node:fs/promises";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { buildMainEntry } from "../../apps/desktop/build.mjs";

const [cli, output] = process.argv.slice(2);
const source = fileURLToPath(new URL("../../apps/desktop/src/terminal-review.ts", import.meta.url));
await buildMainEntry("review", source, output);
const { foreground } = createRequire(import.meta.url)(join(output, "review.cjs"));
let input = "";
for await (const chunk of process.stdin) input += chunk;
const request = JSON.parse(input);
const controller = new AbortController();
const timeout = setTimeout(() => controller.abort(), 50_000);
let launcher;
try {
  const result = await foreground(cli, request, controller.signal, () => true, async path => {
    const script = await readFile(path, "utf8");
    if (script.includes(request.profile) || script.includes(request.vault) ||
        ((await stat(path)).mode & 0o777) !== 0o700) throw new Error("Launcher scope");
    launcher = path;
    console.log("LAUNCH " + path);
  });
  const removed = await stat(launcher).then(() => false, err => err.code === "ENOENT");
  if (!removed || !result || result.kit !== "check" || typeof result.owner !== "string" ||
      Object.keys(result).length !== 2) throw new Error("Broker reply");
  console.log("CHECK " + result.owner);
} finally {
  clearTimeout(timeout);
}
