import { readFileSync } from "node:fs";
import { create, toBinary } from "@bufbuild/protobuf";
import { expect, test } from "vitest";
import { manifestLimit } from "../bridge";
import { PlanResponseSchema } from "../generated/bunker/control/v1/control_pb";
import { Frames } from "./grpc";
import { decodePlan, maxPlanReply, planMethod } from "./plan";

const json = readFileSync(new URL("../../../../tests/fixtures/plan.json", import.meta.url), "utf8");
const digest = "a9ac83297f1db8e469e2282ab6f088f2c7899fe7187c744c6c8c6d7f3b767e2f";

function response(data: string | Buffer = json, hash = Buffer.from(digest, "hex")) {
  const message = create(PlanResponseSchema, {
    planSha256: hash,
    normalizedJson: Buffer.from(data),
  });
  return Buffer.from(toBinary(PlanResponseSchema, message));
}

test("projects only the effective plan and a lowercase digest", () => {
  expect(decodePlan(response())).toEqual({ plan: JSON.parse(json), plan_sha256: digest });
});

test("rejects malformed, ambiguous and noncanonical protobuf envelopes", () => {
  const bytes = response();
  for (const raw of [
    Buffer.alloc(0),
    bytes.subarray(0, -1),
    response("", Buffer.alloc(0)),
    response(json, Buffer.alloc(32)),
    response(json, Buffer.alloc(31, 1)),
    response(json, Buffer.alloc(33, 1)),
    Buffer.concat([bytes, Buffer.from([0x18, 0x01])]),
    Buffer.concat([bytes.subarray(0, 34), bytes]),
    Buffer.concat([bytes.subarray(34), bytes.subarray(0, 34)]),
    Buffer.concat([Buffer.from([10, 0xa0, 0]), bytes.subarray(2)]),
    response(Buffer.alloc(manifestLimit + 1)),
  ])
    expect(() => decodePlan(raw)).toThrow("incompatible");
});

test("requires valid UTF-8, unique keys, explicit zeros and valid placement", () => {
  const p = JSON.parse(json);
  const { placement, service } = p;
  for (const edited of [
    "",
    Buffer.concat([Buffer.from([0x80]), Buffer.from(json)]),
    `\uFEFF${json}`,
    `{"name":"other",${json.slice(1)}`,
    JSON.stringify({ ...p, extra: true }),
    JSON.stringify({ ...p, placement: { ...placement, max_spend_microunits: undefined } }),
    JSON.stringify({ ...p, placement: { ...placement, max_spend_microunits: "1" } }),
    JSON.stringify({ ...p, placement: { ...placement, desired_instances: "4" } }),
    JSON.stringify({ ...p, placement: { ...placement, minimum_ready: "4" } }),
    JSON.stringify({ ...p, placement: { ...placement, remote_storage_copies: "3" } }),
    JSON.stringify({ ...p, placement: { ...placement, duration_seconds: "86401" } }),
    JSON.stringify({ ...p, placement: { ...placement, duration_seconds: 28800 } }),
    JSON.stringify({ ...p, service: { ...service, capabilities: ["build"] } }),
    JSON.stringify({ ...p, service: { ...service, limits: { ...service.limits, wall_ms: "0" } } }),
    JSON.stringify({ ...p, author: { ...p.author, max_builds_per_revision: "3" } }),
  ])
    expect(() => decodePlan(response(edited))).toThrow("incompatible");
});

test("Plan uses its own frame limit even on bytewise delivery", () => {
  const header = Buffer.alloc(5);
  header.writeUInt32BE(maxPlanReply, 1);
  for (const method of ["", `${planMethod}s`, "/bunker.control.v1.Control/Challenge"])
    expect(() => [...new Frames(method).read(header)]).toThrow("incompatible");
  const frames = new Frames(planMethod);
  const messages = [...frames.read(header)];
  const byte = Buffer.of(0x61);
  for (let i = 0; i < maxPlanReply; ++i) {
    for (const message of frames.read(byte)) messages.push(message);
  }
  frames.finish();
  expect(messages.length).toBe(1);
  expect(messages[0]?.length).toBe(maxPlanReply);
  header.writeUInt32BE(maxPlanReply + 1, 1);
  expect(() => [...new Frames(planMethod).read(header)]).toThrow("incompatible");
});
