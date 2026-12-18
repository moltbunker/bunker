import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(import.meta.url);
export function buildNative() {
  const headers = resolve(dirname(process.execPath), "../include/node");
  const target = resolve(dirname(here), "../.vite/native");
  mkdirSync(target, { recursive: true });
  const linkage =
    process.platform === "darwin"
      ? ["-bundle", "-undefined", "dynamic_lookup"]
      : ["-shared", "-fPIC"];
  execFileSync(
    "cc",
    [
      "-std=c11",
      "-O2",
      "-Wall",
      "-Wextra",
      "-Werror",
      "-fvisibility=hidden",
      "-I",
      headers,
      ...linkage,
      resolve(dirname(here), "control-peer.c"),
      "-o",
      resolve(target, "control-peer.node"),
    ],
    { stdio: "inherit" },
  );
}

if (process.argv[1] && resolve(process.argv[1]) === here) buildNative();
