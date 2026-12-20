import { once } from "node:events";
import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { connect } from "node:net";
import { dirname, join } from "node:path";
import { expect, test } from "vitest";
import { foreground } from "./terminal-review";

const mac = test.runIf(process.platform === "darwin");
const request = { action: "kit-check", profile: "/local/example", vault: "/local/private/owner.vault" } as const;

mac("a wrong challenge gets no request, and the launcher is removed", async () => {
  let directory = "", received = "";
  await expect(foreground("/example/cli", request, new AbortController().signal, () => true, async path => {
    directory = dirname(path);
    const socket = connect(join(directory, "review.sock"));
    socket.on("data", data => { received += data; });
    socket.end(`${"0".repeat(64)}\n`);
    await once(socket, "close");
  })).rejects.toThrow("review");
  expect(received).toBe("");
  expect(directory).toMatch(/^\/private\/tmp\/bnk-review-/);
  expect(existsSync(directory)).toBe(false);
});

mac("closing a review cancels a connected terminal before any receipt", async () => {
  const controller = new AbortController();
  let directory = "", received = "";
  await expect(foreground("/path with ' and $/cli", request, controller.signal, () => true, async path => {
    directory = dirname(path);
    const script = await readFile(path, "utf8");
    const token = script.match(/BUNKER_REVIEW_TOKEN=([a-f0-9]{64})/)?.[1];
    if (!token || script.includes(request.vault) || script.includes(request.profile)) return;
    const socket = connect(join(directory, "review.sock"));
    socket.write(`${token}\n`);
    const [data] = await once(socket, "data");
    received = data.toString();
    controller.abort();
    await once(socket, "close");
  })).rejects.toThrow("review");
  expect(JSON.parse(received)).toEqual(request);
  expect(existsSync(directory)).toBe(false);
});
