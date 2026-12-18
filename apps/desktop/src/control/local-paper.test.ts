import { create, toBinary } from "@bufbuild/protobuf";
import { expect, test } from "vitest";
import { InvokeResponseSchema } from "../generated/bunker/control/v1/control_pb";
import { decodeLocalPaper } from "./local-paper";
import { ControlError } from "./endpoint";

const id = "a".repeat(32);
const digest = Buffer.from("9f7651f28bb3e00ba5853c558673c6e534d615560690e1c47d557c60fb9523eb", "hex");
const boot = 9007199254740993n;
function encode(reply: Uint8Array, key = id, generation = boot, componentSha256 = digest) {
  return Buffer.from(toBinary(InvokeResponseSchema, create(InvokeResponseSchema, {
    generation, requestId: key, componentSha256, reply,
  })));
}
const decode = (raw: Buffer) => decodeLocalPaper(raw, "search", "lab", boot, id);

test("paper replies belong to this operation, boot and local component", () => {
  const valid = Buffer.from("p002\np003");
  expect(decode(encode(valid))).toEqual({
    ok: true, profile: "lab", route: "search", generation: String(boot), reply: "p002\np003",
  });
  expect(decode(encode(Buffer.alloc(0)))).toMatchObject({ ok: true, reply: "" });
  for (const raw of [
    encode(valid, "other"), encode(valid, id, boot - 1n), encode(valid, id, boot, Buffer.alloc(32)),
    Buffer.concat([encode(valid), Buffer.of(40,1)]), Buffer.concat([encode(valid), encode(valid)]),
    encode(Buffer.from("p002\np002")), encode(Buffer.from("p002\np001")), encode(Buffer.from("p1")),
    encode(Buffer.from([0xff])), Buffer.alloc(70000),
  ]) expect(() => decode(raw)).toThrow(ControlError);
});

test("document titles cannot contain control characters or invalid text", () => {
  for (const raw of [Buffer.of(0xff), Buffer.from("a\u202eb"), Buffer.from("text\n"), Buffer.alloc(0)])
    expect(() => decodeLocalPaper(encode(raw), "document", "lab", boot, id)).toThrow(ControlError);
});
