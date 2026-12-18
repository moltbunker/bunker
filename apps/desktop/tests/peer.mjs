// Deliberately invalid replies from a disposable, same-UID private peer.
// These tests supplement the normal daemon integration in control.mjs.
import assert from "node:assert/strict";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { once } from "node:events";
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http2";
import { createRequire } from "node:module";
import { join } from "node:path";
import { create, toBinary } from "@bufbuild/protobuf";
import { buildMainEntry } from "../build.mjs";

function reply(stream, body) {
  const bytes = Buffer.alloc(body.length + 5);
  bytes.writeUInt32BE(body.length, 1);
  bytes.set(body, 5);
  stream.respond({ ":status": 200, "content-type": "application/grpc" }, { waitForTrailers: true });
  stream.once("wantTrailers", () => stream.sendTrailers({ "grpc-status": "0" }));
  stream.end(bytes);
}

export async function testPeer(getStatus) {
  await buildMainEntry("wire", "src/generated/bunker/control/v1/control_pb.ts", ".vite/test-wire");
  const { ActivitySchema, ChallengeResponseSchema, StatusSchema } = createRequire(import.meta.url)(
    "../.vite/test-wire/wire.cjs",
  );
  const dir = realpathSync.native(mkdtempSync("/tmp/bunker-peer-"));
  const socket = join(dir, "control.sock");
  const profile = createHash("sha256").update(dir).digest("hex");
  const key = randomBytes(32);
  const server = createServer();
  let scenario;
  let operations = 0;
  server.on("stream", async (stream, headers) => {
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    if (headers[":path"] === "/bunker.control.v1.Control/Challenge") {
      if (scenario === "timeout") return;
      const request = Buffer.concat(chunks).subarray(5);
      const now = Math.floor(Date.now() / 1000);
      const challenge = create(ChallengeResponseSchema, {
        nonce: randomBytes(32),
        generation: 3n,
        expiresAtUnix: BigInt(now + (scenario === "expired" ? -1 : 15)),
      });
      const hmac = createHmac("sha256", key).update("bunker/control/challenge/v1");
      for (const part of [request, toBinary(ChallengeResponseSchema, challenge)]) {
        const size = Buffer.alloc(4);
        size.writeUInt32BE(part.length);
        hmac.update(size).update(part);
      }
      challenge.serverProof = hmac.digest();
      reply(stream, toBinary(ChallengeResponseSchema, challenge));
      return;
    }
    operations++;
    const status = create(StatusSchema, {
      major: scenario === "version" ? 2 : 1,
      generation: scenario === "generation" ? 2n : 3n,
      state: 2,
      profile: scenario === "profile" ? "other" : profile,
      capabilities: scenario === "role" ? 511 : 15,
    });
    assert.equal(headers[":path"], "/bunker.control.v1.Control/GetActivity");
    reply(stream, toBinary(ActivitySchema, create(ActivitySchema, { status })));
  });
  try {
    writeFileSync(join(dir, "control-desktop.key"), key, { flag: "wx", mode: 0o600 });
    server.listen(socket);
    await once(server, "listening");
    chmodSync(socket, 0o600);
    for (const [mode, state] of [
      ["version", "incompatible"],
      ["generation", "incompatible"],
      ["profile", "incompatible"],
      ["role", "incompatible"],
      ["expired", "denied"],
      ["timeout", "timeout"],
    ]) {
      scenario = mode;
      await assert.rejects(getStatus(dir, AbortSignal.timeout(6000)), { state });
    }
    assert.equal(operations, 4);
  } finally {
    server.close();
    key.fill(0);
    rmSync(dir, { recursive: true, force: true });
  }
}
