import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { expect, test } from "vitest";
import { LocalBunker } from "../../sdk/typescript/src/local";

const root = fileURLToPath(new URL("../../", import.meta.url));
const binary = join(root, ".build/bin/bunker");
const daemon = join(root, ".build/bin/bunkerd");
const manifest = join(root, "paper-index.yaml");
const execute = promisify(execFile);

async function json(cwd: string, file: string, args: string[], timeout = 5000) {
  const { stdout } = await execute(file, args, {
    cwd,
    env: {},
    timeout,
    killSignal: "SIGKILL",
    maxBuffer: 128 * 1024,
    encoding: "utf8",
  });
  return JSON.parse(stdout);
}

test("local SDK agrees with the CLI through an approved intent, restart and cancellation", async () => {
  const dir = await mkdtemp(join(root, ".build/sdk-"));
  const profile = join(dir, "node");
  const cli = (...args: string[]) => json(dir, binary, [...args, "--profile", profile]);
  try {
    const { owner, signed, expires } = await json(
      dir,
      "/usr/bin/python3",
      ["-I", "-B", join(root, "tests/sdk/approval.py")],
      45000,
    );
    expect(owner).toMatch(/^[a-f0-9]{64}$/);
    expect(signed).toMatch(/^(?:[a-f0-9]{2})+$/);
    const proof = join(dir, "approval.hex");
    await writeFile(proof, `${signed}\n`, { mode: 0o600, flag: "wx" });
    const sdk = new LocalBunker({ binary, profile });
    const run = async <T>(check: (signal: (name: NodeJS.Signals) => boolean) => Promise<T>) => {
      const child = spawn(
        daemon,
        ["run", "--profile", profile, "--owner", owner, "--owner-network", "research"],
        {
          cwd: dir,
          env: {},
          stdio: ["ignore", "pipe", "ignore"],
          timeout: 30000,
          killSignal: "SIGKILL",
        },
      );
      const closed = once(child, "close");
      const lines = createInterface({ input: child.stdout });
      try {
        const [line] = await Promise.race([
          once(lines, "line", { signal: AbortSignal.timeout(10000) }),
          closed,
        ]);
        if (typeof line !== "string" || JSON.parse(line).msg !== "ready")
          throw new Error("Disposable daemon startup failed");
        const result = await check((name) => child.kill(name));
        await cli("stop");
        expect((await closed)[0]).toBe(0);
        return result;
      } finally {
        if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
        await closed;
        lines.close();
      }
    };

    const { intent, pending } = await run(async (signal) => {
      const status = await sdk.status();
      expect(status).toEqual(await cli("status"));
      expect(status).toMatchObject({
        generation: "1",
        state: "STATE_READY",
        activeJobs: 0,
      });
      expect(signal("SIGSTOP")).toBe(true);
      try {
        await expect(sdk.status({ timeoutMs: 200 })).rejects.toMatchObject({
          kind: "timeout",
        });
      } finally {
        signal("SIGCONT");
      }

      const draft = await sdk.plan(manifest);
      expect(draft).toEqual(await cli("plan", manifest));
      const hex = await readFile(join(root, "tests/fixtures/plan.cbor.hex"), "utf8");
      const digest = createHash("sha256").update(Buffer.from(hex.trim(), "hex")).digest("hex");
      expect(draft).toEqual({
        plan_sha256: digest,
        plan: JSON.parse(await readFile(join(root, "tests/fixtures/plan.json"), "utf8")),
      });
      expect(draft.plan.service.limits.effects_per_event).toBe("0");
      expect(draft.plan.placement.max_spend_microunits).toBe("0");

      const precise = join(dir, "precise.yaml");
      const source = await readFile(manifest, "utf8");
      await writeFile(
        precise,
        source.replace("fuel_per_event: 10000000", "fuel_per_event: 9007199254740993"),
      );
      const high = await sdk.plan(precise);
      expect(high).toEqual(await cli("plan", precise));
      expect(high.plan.service.limits.fuel_per_event).toBe("9007199254740993");
      expect(high.plan_sha256).not.toBe(digest);

      const approved = await sdk.approve(manifest, proof);
      expect(approved).toEqual({
        approval_id: createHash("sha256").update(Buffer.from(signed, "hex")).digest("hex"),
        plan_sha256: digest,
        expires_at_unix: expires,
      });
      const intent = {
        id: "sdk-request-1",
        digest,
        approval: approved.approval_id,
      };
      const pending = await sdk.deploy(intent);
      expect(pending).toEqual(
        await cli("deploy", "--id", intent.id, "--digest", digest, "--approval", intent.approval),
      );
      expect(pending).toMatchObject({
        plan_sha256: digest,
        revision: "1",
        phase: "pending",
        ready: 0,
        retained_remote: 0,
      });
      return { intent, pending };
    });

    await run(async () => {
      expect((await sdk.status()).generation).toBe("2");
      expect(await sdk.deploy(intent)).toEqual(pending);
      const id = pending.deployment_id;
      await expect(sdk.cancel(id, { signal: AbortSignal.abort() })).rejects.toMatchObject({
        kind: "cancelled",
      });
      expect(await cli("inspect", id)).toEqual(pending);
      expect((await sdk.cancel(id)).request_id).toMatch(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/);
      const cancelled = await cli("inspect", id);
      expect(cancelled).toEqual({
        ...pending,
        revision: "2",
        phase: "cancelled",
      });
      await cli("cancel", id);
      expect(await sdk.inspect(id)).toEqual(cancelled);
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}, 120000);
