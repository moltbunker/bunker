// Started by TestWorkflowLocalControl with a private disposable owner node.
import { readFile, realpath } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test } from "vitest";
import { LocalBunker } from "../../sdk/typescript/src/local";

const profile = process.env.BUNKER_TEST_WORKFLOW;
test.skipIf(!profile)("signed model request and recovered email through the live CLI", async () => {
  if (
    !profile ||
    !/^\/private\/tmp\/bunker-wf-[0-9]+$/.test(profile) ||
    (await realpath(profile)) !== profile
  )
    throw new Error("Expected disposable owner profile");
  const binary = fileURLToPath(new URL("../../.build/workflow-bin/bunker", import.meta.url));
  const client = new LocalBunker({ binary, profile });
  const { operation, generation, request, mail, receipt, pending, message, timer, schedule } = JSON.parse(
    await readFile(join(profile, "synthetic.json"), "utf8"),
  );
  const target = { operation, generation };
  const scheduled = await client.workflow({
    operation: timer,
    generation,
    action: "schedule",
    packet: Buffer.from(schedule, "hex"),
    id: "sdk-schedule",
  });
  expect(scheduled.phase).toBe("queued");
  const cancelled = await client.workflow({
    operation: timer,
    generation,
    action: "cancel",
    id: "sdk-cancel",
  });
  expect(cancelled).toEqual({ operation: timer, binding: "model-complete", phase: "cancelled", reply: "" });
  const submit = await client.workflow({
    ...target,
    action: "submit",
    packet: Buffer.from(request, "hex"),
    id: "sdk-submit",
  });
  expect(submit).toEqual({ operation, binding: "model-complete", phase: "queued", reply: "" });
  const result = await client.workflow({ ...target, action: "dispatch", id: "sdk-dispatch" });
  expect(result.phase).toBe("completed");
  expect(Buffer.from(result.reply, "hex").toString()).toBe("summary");
  const needsApproval = await client.workflow({
    operation: pending,
    generation,
    action: "submit",
    packet: Buffer.from(message, "hex"),
    id: "sdk-email",
  });
  expect(needsApproval).toEqual({
    operation: pending,
    binding: "email-send",
    phase: "pending_approval",
    reply: "",
  });
  const lost = await client.workflow({
    operation: mail,
    generation,
    action: "status",
    id: "sdk-status",
  });
  expect(lost).toEqual({ operation: mail, binding: "email-send", phase: "uncertain", reply: "" });
  const email = await client.workflow({
    operation: mail,
    generation,
    action: "reconcile",
    packet: Buffer.from(receipt, "hex"),
    id: "sdk-reconcile",
  });
  expect(email.binding).toBe("email-send");
  expect(email.phase).toBe("completed");
  expect(Buffer.from(email.reply, "hex").toString()).toBe("sent");
});
