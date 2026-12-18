import { create } from "@bufbuild/protobuf";
import type { MessageBoxOptions } from "electron";
import { expect, test, vi } from "vitest";
import { ProviderControlReplySchema } from "./generated/bunker/control/v1/control_pb";
import {
  type ProviderLimits,
  editProviderLimits,
  limitsResult,
  paperLimitDenial,
} from "./provider-limits";

const profile = "/private/tmp/unit/profile";
const revision = "a".repeat(64);
const current = { state: "ready", preset: "local", revision } as const;
const change = { preset: "standard", revision } as const;
const saved = {
  state: "ready",
  preset: "standard",
  revision: "b".repeat(64),
} as const;
const reply = (values = {}) => create(ProviderControlReplySchema, { action: "read", ...values });

test("requires the selected preset and a new revision for each save", () => {
  const good = { action: "save", ...saved };
  expect(limitsResult(reply(good), change)).toEqual(saved);
  expect(limitsResult(reply({ ...current, preset: "unset" })).state).toBe("ready");
  for (const invalid of [
    { revision },
    { preset: "local" },
    { preset: "unset" },
    { revision: revision.toUpperCase() },
    { revision: "a".repeat(65) },
    { preset: "other" },
    { action: "read" },
    { state: "profile_busy" },
    { storageBytes: 29083n },
  ]) {
    expect(limitsResult(reply({ ...good, ...invalid }), change)).toEqual({
      state: "unknown",
    });
  }
  expect(limitsResult(reply(good)).state).toBe("unknown");
});

test("rejects stale changes and operator-managed settings without reflecting diagnostics", () => {
  expect(paperLimitDenial(current)).toBeUndefined();
  expect(paperLimitDenial({ ...current, preset: "paused" })).toContain("Paused");
  for (const state of ["operator_settings", "profile_busy", "limits_conflict"]) {
    const result = limitsResult(reply({ state }));
    expect(result.state).toBe(state);
    expect(paperLimitDenial(result)).toBeTruthy();
  }
  expect(paperLimitDenial(limitsResult(reply({ state: "private-marker" })))).not.toContain(
    "private-marker",
  );
  expect(paperLimitDenial({ state: "upgrade" })).toContain("Update");
});

test("shows exact limits and confirms only a changed preset with the original revision", async () => {
  const signal = new AbortController().signal;
  const read = vi.fn<ProviderLimits>().mockResolvedValueOnce(current).mockResolvedValueOnce(saved);
  const prompts: MessageBoxOptions[] = [];
  await editProviderLimits(
    profile,
    read,
    async (box) => {
      expect(box.defaultId).toBe(0);
      expect(box.cancelId).toBe(0);
      prompts.push(box);
      if (prompts.length === 1) {
        expect(box.buttons).toEqual(["Cancel", "Paused", "Local", "Standard", "Expanded"]);
        expect(box.detail).toContain("Current limits  Local");
        return { response: 3 };
      }
      if (prompts.length === 2) {
        expect(read).toHaveBeenCalledOnce();
        expect(box.detail).toContain("2 jobs · 1 GiB memory · 256 MiB storage · 1 MiB/s traffic");
        expect(box.detail).toContain(profile);
        return { response: 1 };
      }
      expect(box.message).toBe("Provider limits saved");
      return { response: 0 };
    },
    signal,
  );
  expect(prompts).toHaveLength(3);
  expect(read.mock.calls).toEqual([[signal], [signal, change]]);
});

test("cancellation, interruption and selecting the current preset cannot save", async () => {
  for (const [choice, confirm, abort] of [
    [0, 0, 0],
    [2, 1, 0],
    [3, 0, 0],
    [3, 1, 1],
    [3, 1, 2],
  ] as const) {
    const read = vi.fn<ProviderLimits>().mockResolvedValue(current);
    const session = new AbortController();
    let step = 0;
    await editProviderLimits(
      profile,
      read,
      async () => {
        if (++step === abort) session.abort();
        return { response: step === 1 ? choice : confirm };
      },
      session.signal,
    );
    expect(read).toHaveBeenCalledExactlyOnceWith(session.signal);
  }
});

test("a conflicting save is reported once and never retried", async () => {
  const run = vi
    .fn<ProviderLimits>()
    .mockResolvedValueOnce(current)
    .mockResolvedValueOnce({ state: "limits_conflict" });
  const show = vi.fn(async (_options: MessageBoxOptions) => ({ response: 1 }));
  await editProviderLimits(profile, run, show, new AbortController().signal);
  expect(run).toHaveBeenCalledTimes(2);
  expect(show.mock.lastCall?.[0].type).toBe("warning");
  expect(show.mock.lastCall?.[0].detail).toContain("changed during review");
});
