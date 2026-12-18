import { create } from "@bufbuild/protobuf";
import { expect, test } from "vitest";
import { ProviderControlReplySchema } from "./generated/bunker/control/v1/control_pb";
import { providerResult, providerSummary } from "./provider-check";

const reply = (change = {}) =>
  create(ProviderControlReplySchema, {
    action: "check",
    state: "passed",
    storageBytes: 268435456n,
    ...change,
  });

test("requires a complete isolated check within the fixed lease ceiling", () => {
  const full = providerResult(reply());
  expect(full).toEqual({ state: "passed", storageBytes: 268435456 });
  expect(providerSummary(full)).toContain("256 MiB storage");
  expect(providerSummary(providerResult(reply({ storageBytes: 29083n })))).toContain("under 1 MiB");
  for (const change of [
    { action: "read" },
    { preset: "local" },
    { revision: "a".repeat(64) },
    { storageBytes: 268435457n },
    { storageBytes: 29082n },
    { storageBytes: 0n },
    { state: "capacity" },
  ])
    expect(providerResult(reply(change)).state).toBe("unknown");
});

test("uses fixed failure guidance without reflecting daemon output", () => {
  for (const state of ["capacity", "telemetry", "installation", "timeout", "privateMarker"]) {
    const result = providerResult(reply({ state, storageBytes: 0n }));
    expect(result.state).toBe(state === "privateMarker" ? "unknown" : state);
    expect(providerSummary(result)).not.toContain("privateMarker");
  }
  expect(providerSummary({ state: "upgrade" })).toContain("Update");
});
