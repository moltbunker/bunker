// Offline development fixture only. Never accept a project, package, path,
// option or guest binary from an author. Only pinned bytes enter the tools.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

assert.equal(process.argv.length, 2);
const source = dirname(fileURLToPath(import.meta.url));
const target = fileURLToPath(new URL("../../../target", import.meta.url));
assert.equal(realpathSync.native(target), target);
const require = createRequire(import.meta.url);
const compiler = require.resolve("assemblyscript/package.json");
const binaryen = createRequire(compiler).resolve("binaryen/package.json");
const compilerDir = dirname(compiler);
const toolsDir = dirname(binaryen);
assert.equal(require(compiler).version, "0.28.9");
assert.equal(require(binaryen).version, "123.0.0-nightly.20250530");

function checked(path, expected) {
  const stat = lstatSync(path);
  assert(stat.isFile() && stat.size > 0 && stat.size < 256 * 1024);
  const bytes = readFileSync(path);
  assert.equal(
    createHash("sha256").update(bytes).digest("hex"),
    expected,
    "Changed example or tool output. Review before running.",
  );
  return bytes;
}

const work = mkdtempSync(join(target, "guest-typescript-"));
function run(script, ...args) {
  execFileSync(process.execPath, [script, ...args], {
    cwd: work,
    timeout: 30_000,
    maxBuffer: 64 * 1024,
    env: { HOME: work, TMPDIR: work, LC_ALL: "C" },
    stdio: ["ignore", "pipe", "pipe"],
  });
}
try {
  mkdirSync(join(work, "assembly"), { mode: 0o700 });
  for (const [file, pin] of [
    ["assembly/adapter.ts", "32fe0b5af171625da07ddaa108e4620f49e8cd4fb5af37d1986a24a5417bef60"],
    ["paper.ts", "58df93508f9aea91c3c02765bb424cc6fcd24ff04d8189aec15f5ea7f0a90112"],
  ]) {
    writeFileSync(join(work, file), checked(join(source, file), pin), { flag: "wx" });
  }
  run(
    join(compilerDir, "bin/asc.js"),
    "assembly/adapter.ts",
    "--runtime",
    "stub",
    "--use",
    "abort=",
    "--initialMemory",
    "2",
    "--maximumMemory",
    "1024",
    "--optimize",
    "--exportStart",
    "__prepare",
    "--outFile",
    "init.wasm",
  );
  // Only fold the reviewed allocator initializer. The component profile
  // prohibits start functions and does not permit any helper imports.
  checked(
    join(work, "init.wasm"),
    "5b1ef814285dc45c02111a794dbdd2e025cb7cb1560f0f35b751cedfe10a994d",
  );
  run(
    join(toolsDir, "bin/wasm-ctor-eval"),
    "init.wasm",
    "--ctors=__prepare",
    "--enable-bulk-memory",
    "--enable-sign-ext",
    "--enable-nontrapping-float-to-int",
    "-o",
    "core.wasm",
  );
  const pin = "9481eb26e1b9113a1cb0f2654d82142e3520067a63c56a138ca88246334d861f";
  const core = checked(join(work, "core.wasm"), pin);
  const out = join(target, "paper-typescript.raw.wasm");
  try {
    writeFileSync(out, core, { flag: "wx", mode: 0o600 });
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    checked(out, pin);
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}
