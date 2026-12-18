import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  constants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const digest = (path) => createHash("sha256").update(readFileSync(path)).digest("hex");

// Only used by the local development test. Neither Electron nor the daemon
// receives a source path or a command to install or sign a worker.
export function installPaper(profile) {
  assert.equal(process.platform, "darwin", "Requires macOS hardened worker checks");
  assert.notEqual(process.getuid(), 0, "Requires an unprivileged user");
  mkdirSync(profile, { mode: 0o700 });
  writeFileSync(
    join(profile, "node.toml"),
    "version=1\n[limits]\nmax_jobs=1\nmemory_bytes=536870912\nstorage_bytes=134217728\ntraffic_bytes_per_second=0\nshutdown_ms=5000\n",
    { flag: "wx", mode: 0o600 },
  );
  const service = join(profile, "paper");
  mkdirSync(service, { mode: 0o700 });
  function install(name, mode, maxBytes) {
    const source = join(root, "target", name);
    const info = lstatSync(source);
    assert(info.isFile() && info.uid === process.getuid() && !(info.mode & 0o7022));
    assert(info.size > 0 && info.size <= maxBytes);
    const path = join(service, name.split("/").at(-1));
    copyFileSync(source, path, constants.COPYFILE_EXCL);
    chmodSync(path, mode);
    return path;
  }
  const component = install("paper-index.component.wasm", 0o400, 2 << 20);
  const expected = readFileSync(join(root, "sdk/rust/paper-index/component.sha256"), "utf8").trim();
  assert.equal(digest(component), expected);
  const worker = install("debug/bunker-worker", 0o700, 128 << 20);
  execFileSync(
    "/usr/bin/codesign",
    ["--force", "--sign", "-", "--timestamp=none", "--options", "runtime", worker],
    { env: {}, timeout: 5000, stdio: "pipe" },
  );
  chmodSync(worker, 0o500);
  return {
    paperPin: digest(worker),
    async query(cli, generation, id) {
      const result = await cli("invoke", "search", "search", "--id", id, "--generation", generation);
      assert.deepEqual(result, {
        request_id: id,
        generation,
        component_sha256: expected,
        reply: "p002\np003",
      });
      assert.deepEqual(readdirSync(service).sort(), ["bunker-worker", "paper-index.component.wasm"]);
      assert(!existsSync(join(profile, "control-lifecycle.key")));
    },
  };
}
