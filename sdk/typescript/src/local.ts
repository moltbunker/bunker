// Node-only entry point. The caller selects an installed CLI it trusts.
// The local SDK does not need a daemon credential.
import { type ChildProcessByStdio, spawn } from "node:child_process";
import { isAbsolute, resolve } from "node:path";
import type { Readable, Writable } from "node:stream";
import { z } from "zod";
import { BunkerError, type ErrorKind, type RequestOptions } from "./errors";
import {
  acknowledgement,
  approval,
  type Cancellation,
  type Deployment,
  type DeployRequest,
  deployment,
  deploymentId,
  deployRequest,
  type LocalStatus,
  type PlanApproval,
  type PlanPreview,
  preview,
  status,
  type WorkflowRequest,
  type WorkflowStatus,
  workflowRequest,
  workflowStatus,
} from "./local_types";

export { BunkerError, type RequestOptions } from "./errors";
export type {
  Cancellation,
  Deployment,
  DeployRequest,
  LocalStatus,
  PlanApproval,
  PlanPreview,
  WorkflowRequest,
  WorkflowStatus,
} from "./local_types";

const path = z
  .string()
  .max(4096)
  .refine(
    (p) =>
      isAbsolute(p) && p !== "/" && !p.includes("\0") && !/\p{Cs}/u.test(p) && resolve(p) === p,
  );
const config = z.strictObject({ binary: path, profile: path });
const options = z.strictObject({
  signal: z.instanceof(AbortSignal).optional(),
  timeoutMs: z.number().int().min(1).max(60_000).optional(),
});
type Command = "status" | "plan" | "approve" | "deploy" | "inspect" | "cancel" | "workflow";

function checked<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new BunkerError("invalid");
  return parsed.data;
}

// No automatic retries. Reconcile a lost deployment reply using the same
// request ID and inputs. Inspect a cancelled intent before taking more action.
export class UnconfirmedMutationError extends BunkerError {
  readonly outcome = "unknown";
  constructor(kind: ErrorKind, operationId?: string) {
    super(kind, undefined, operationId);
  }
}

function diagnostic(stderr: string): ErrorKind {
  switch (stderr) {
    case "invalid control arguments":
    case "invalid manifest or signed approval":
      return "invalid";
    case "control request conflicts with existing state":
      return "conflict";
    case "control resource not found":
      return "missing";
    case "control resource limit reached":
      return "limited";
    case "control request denied":
    case "control precondition failed":
      return "denied";
    case "context canceled":
      return "cancelled";
    case "context deadline exceeded":
      return "timeout";
    case "invalid daemon response":
      return "protocol";
    default:
      return "unavailable";
  }
}

// Every supported CLI action emits one compact JSON line. Compare its
// normalized representation before validation to reject duplicate keys,
// lossy numeric conversions, extra output and malformed UTF-8.
function decode<T>(bytes: Buffer, schema: z.ZodType<T>): T {
  const text = new TextDecoder("utf-8", {
    fatal: true,
    ignoreBOM: true,
  }).decode(bytes);
  const data: unknown = JSON.parse(text);
  const canonical = JSON.stringify(data).replace(
    /[<>&\u2028\u2029]/gu,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
  if (text !== `${canonical}\n`) throw new BunkerError("protocol");
  return schema.parse(data);
}

export interface LocalOptions {
  binary: string;
  profile: string;
}

export class LocalBunker {
  readonly #config: LocalOptions;

  constructor(connection: LocalOptions) {
    this.#config = checked(config, connection);
  }

  // The legacy CLI count includes reserved slots.
  status(settings?: RequestOptions): Promise<LocalStatus> {
    return this.#run("status", [], status, settings);
  }

  async plan(manifest: string, settings?: RequestOptions): Promise<PlanPreview> {
    return this.#run("plan", [checked(path, manifest)], preview, settings);
  }

  // Register an existing public owner signature. No signing material is accepted.
  async approve(
    manifest: string,
    signedApproval: string,
    settings?: RequestOptions,
  ): Promise<PlanApproval> {
    return this.#run(
      "approve",
      [checked(path, manifest), checked(path, signedApproval)],
      approval,
      settings,
    );
  }

  // Creates only a pending intent. The caller retains the ID across retries.
  async deploy(input: DeployRequest, settings?: RequestOptions): Promise<Deployment> {
    const request = checked(deployRequest, input);
    const args = ["--id", request.id, "--digest", request.digest, "--approval", request.approval];
    const result = await this.#run("deploy", args, deployment, settings, request.id);
    if (result.plan_sha256 !== request.digest || result.launch_state) {
      throw new UnconfirmedMutationError("protocol", request.id);
    }
    return result;
  }

  async inspect(id: string, settings?: RequestOptions): Promise<Deployment> {
    const result = await this.#run("inspect", [checked(deploymentId, id)], deployment, settings);
    if (result.deployment_id !== id) throw new BunkerError("protocol");
    return result;
  }

  async cancel(id: string, settings?: RequestOptions): Promise<Cancellation> {
    return this.#run("cancel", [checked(deploymentId, id)], acknowledgement, settings, id);
  }

  // The stable operation names the signed action. Each control call uses
  // a fresh RPC ID. A lost dispatch reply must be reconciled via status.
  async workflow(input: WorkflowRequest, settings?: RequestOptions): Promise<WorkflowStatus> {
    const request = checked(workflowRequest, input);
    const { action, operation, generation, id } = request;
    return this.#run(
      "workflow",
      [action, "--generation", generation, "--id", id, "--operation", operation],
      workflowStatus.refine((result) => result.operation === operation),
      settings,
      action === "status" ? undefined : operation,
      "packet" in request ? request.packet : undefined,
    );
  }

  async #run<T>(
    command: Command,
    args: string[],
    schema: z.ZodType<T>,
    settings: RequestOptions = {},
    operationId?: string,
    packet?: Uint8Array,
  ): Promise<T> {
    const { signal, timeoutMs = 5000 } = checked(options, settings);
    if (command === "workflow" && timeoutMs > 15_000) throw new BunkerError("invalid");
    if (signal?.aborted) throw new BunkerError("cancelled");
    const { binary, profile } = this.#config;
    const flags = ["--profile", profile, "--timeout", `${timeoutMs}ms`];
    const argv =
      command === "workflow" ? [command, ...args, ...flags] : [command, ...flags, ...args];
    const mutation = command === "approve" || operationId !== undefined;
    const input = packet ? `${Buffer.from(packet).toString("hex")}\n` : undefined;
    return new Promise<T>((resolve, reject) => {
      let child: ChildProcessByStdio<Writable | null, Readable, Readable>;
      try {
        const opts = { cwd: "/", shell: false, env: {} };
        child =
          input === undefined
            ? spawn(binary, argv, { ...opts, stdio: ["ignore", "pipe", "pipe"] })
            : spawn(binary, argv, { ...opts, stdio: ["pipe", "pipe", "pipe"] });
      } catch {
        reject(new BunkerError("unavailable"));
        return;
      }

      const output: Buffer[] = [];
      const errors: Buffer[] = [];
      let written = 0;
      let reported = 0;
      let interruption: ErrorKind | undefined;
      let force: ReturnType<typeof setTimeout> | undefined;
      const stop = (kind: ErrorKind) => {
        if (interruption) return;
        interruption = kind;
        child.kill("SIGTERM");
        force = setTimeout(() => child.kill("SIGKILL"), 500);
      };
      const abort = () => stop("cancelled");
      const deadline = setTimeout(() => stop("timeout"), timeoutMs);
      signal?.addEventListener("abort", abort, { once: true });
      child.once("error", () => {
        interruption ??= "unavailable";
      });
      child.stdin?.on("error", () => stop("unavailable"));
      child.stdout.on("error", () => stop("protocol"));
      child.stderr.on("error", () => stop("protocol"));
      child.stdout.on("data", (chunk: Buffer) => {
        if (interruption) return;
        written += chunk.length;
        if (written > 256 * 1024) stop("protocol");
        else output.push(chunk);
      });
      child.stderr.on("data", (chunk: Buffer) => {
        if (interruption) return;
        reported += chunk.length;
        if (reported > 4096) stop("protocol");
        else errors.push(chunk);
      });
      // Wait until the child and its pipes have closed, even on cancellation.
      child.once("close", (code) => {
        clearTimeout(deadline);
        clearTimeout(force);
        signal?.removeEventListener("abort", abort);
        const fail = (kind: ErrorKind) => {
          if (mutation && child.pid !== undefined)
            reject(new UnconfirmedMutationError(kind, operationId));
          else reject(new BunkerError(kind));
        };
        if (interruption) return fail(interruption);
        if (code !== 0) {
          const stderr = Buffer.concat(errors).toString("utf8").trim();
          const kind = diagnostic(stderr);
          if (written || code !== 1) return fail("protocol");
          if (
            kind === "timeout" ||
            kind === "cancelled" ||
            kind === "protocol" ||
            kind === "unavailable" ||
            (command === "cancel" && stderr === "control precondition failed")
          )
            return fail(kind);
          reject(new BunkerError(kind));
          return;
        }
        if (reported) return fail("protocol");
        try {
          resolve(decode(Buffer.concat(output), schema));
        } catch {
          fail("protocol");
        }
      });
      if (input !== undefined) child.stdin?.end(input);
    });
  }
}
