// Operator-selected, local CLI only. Never accept or launch a user-supplied URL.
import { execFile } from "node:child_process";
import { isAbsolute, resolve } from "node:path";
import { z } from "zod";
import { decode } from "./cli_json";
import { BunkerError, type RequestOptions } from "./errors";

export { BunkerError, type RequestOptions } from "./errors";

const account = z
  .string()
  .regex(/^0x[0-9a-fA-F]{40}$/)
  .refine((s) => !/^0x0+$/.test(s));
const hash = z
  .string()
  .regex(/^0x[0-9a-fA-F]{64}$/)
  .refine((s) => !/^0x0+$/.test(s));
const id = z.string().regex(/^[a-f0-9]{32}$/);
const agent = z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}$/);
const name = z
  .string()
  .min(1)
  .refine((s) => s.trim() === s && Buffer.byteLength(s) <= 48);
const symbol = z.string().regex(/^[A-Z][A-Z0-9]{1,9}$/);
const category = z.enum(["Research", "Monitoring", "Development", "Creative", "Other"]);
const description = z.string().refine((s) => Buffer.byteLength(s) <= 1000);
const amount = z.string().regex(/^[0-9]{1,32}(?:\.[0-9]{1,18})?$/);

const request = z.discriminatedUnion("action", [
  z.strictObject({
    action: z.literal("prepare"),
    name,
    symbol,
    agent: agent.optional(),
    category: category.optional(),
    description: description.optional(),
  }),
  z.strictObject({ action: z.literal("drafts") }),
  z.strictObject({ action: z.literal("resume"), id }),
  z.strictObject({ action: z.enum(["launch", "launch_status"]), id, account }),
  z.strictObject({ action: z.enum(["list", "earnings", "activity"]), account }),
  z.strictObject({ action: z.literal("claim"), account, poolId: hash }),
]);

const lowerHash = hash.refine((s) => s === s.toLowerCase());
const pins = z.strictObject({
  origin: z.union([
    z.literal("http://127.0.0.1:14532"),
    z
      .string()
      .max(261)
      .regex(/^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/),
  ]),
  deployment: lowerHash,
});
const launcher = pins.extend({
  version: z.literal(1),
  action: z.literal("launcher"),
  chainId: z.literal(84532),
});
const directFields = z.strictObject({
  chainId: launcher.shape.chainId,
  deployment: lowerHash,
  account,
  agentId: lowerHash,
  status: z.enum(["not_found", "recent", "finalized"]),
  token: account.refine((s) => s === s.toLowerCase()),
  poolId: lowerHash,
});

const result = z.strictObject({
  version: z.literal(1),
  action: z.enum([
    "prepare",
    "drafts",
    "resume",
    "list",
    "earnings",
    "activity",
    "claim",
    "launch",
    "launch_status",
  ]),
  ...directFields.partial().shape,
  drafts: z
    .array(
      z.strictObject({
        id,
        agent: agent.optional(),
        name,
        symbol,
        category,
        description,
        createdAt: z.int().positive(),
      }),
    )
    .max(100)
    .optional(),
  markets: z
    .array(
      z.strictObject({
        poolId: hash,
        agentId: hash,
        creator: account,
        token: account,
        name,
        symbol,
        earned: amount,
        claimed: amount,
        claimable: amount,
      }),
    )
    .max(1000)
    .optional(),
  events: z
    .array(
      z.strictObject({
        kind: z.string().min(1),
        hash,
        block: z.int().nonnegative(),
        time: z.int().positive(),
      }),
    )
    .max(100)
    .optional(),
  reviewUrl: z.string().optional(),
});

export type CreationRequest = z.infer<typeof request>;
export type CreationResult = z.infer<typeof result>;

function matches(
  q: CreationRequest,
  r: CreationResult,
  port: string,
  profile?: z.infer<typeof launcher>,
): boolean {
  if (q.action !== r.action) return false;
  if (q.action === "launch" || q.action === "launch_status") {
    const d = r.drafts?.[0];
    if (
      !profile ||
      !d ||
      d.id !== q.id ||
      r.drafts?.length !== 1 ||
      r.events ||
      r.markets ||
      r.account !== q.account.toLowerCase() ||
      r.chainId !== profile.chainId ||
      r.deployment !== profile.deployment ||
      !r.agentId
    )
      return false;
    if (q.action === "launch_status") {
      if (r.reviewUrl !== undefined || !r.status) return false;
      return r.status === "not_found" ? !r.token && !r.poolId : !!r.token && !!r.poolId;
    }
    if (r.token || r.poolId || r.status) return false;
    // Reconstruct the CLI's exact public fragment, including Go JSON escaping.
    const payload = JSON.stringify({
      version: 3,
      chainId: r.chainId,
      deployment: r.deployment,
      name: d.name,
      symbol: d.symbol,
      account: r.account,
    }).replace(/[<>&\u2028\u2029]/gu, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
    return (
      r.reviewUrl ===
      `${profile.origin}/#/create?draft=${Buffer.from(payload).toString("base64url")}`
    );
  }
  if (Object.keys(directFields.shape).some((key) => Object.hasOwn(r, key))) return false;
  const origin = `http://127.0.0.1:${port}`;
  if (q.action === "prepare" || q.action === "resume") {
    if (!r.reviewUrl?.startsWith(`${origin}/#/create?draft=`)) return false;
  } else if (q.action !== "claim" && r.reviewUrl !== undefined) return false;
  if ("account" in q && r.markets?.some((m) => m.creator.toLowerCase() !== q.account.toLowerCase()))
    return false;
  switch (q.action) {
    case "prepare":
    case "resume": {
      const d = r.drafts?.[0];
      if (!d || r.drafts?.length !== 1 || r.markets || r.events) return false;
      if (q.action === "resume") return d.id === q.id;
      return (
        d.name === q.name &&
        d.symbol === q.symbol &&
        d.agent === q.agent &&
        d.category === (q.category ?? "Other") &&
        d.description === (q.description ?? "")
      );
    }
    case "drafts":
      return !r.markets && !r.events;
    case "activity":
      return !r.markets && !r.drafts;
    case "claim":
      return (
        !r.drafts &&
        !r.events &&
        r.markets?.length === 1 &&
        r.markets[0]?.poolId.toLowerCase() === q.poolId.toLowerCase() &&
        /[1-9]/.test(r.markets[0].claimable) &&
        r.reviewUrl === `${origin}/#/admin/${r.markets[0].poolId}/fees`
      );
    default:
      return !r.drafts && !r.events;
  }
}

export class Creations {
  readonly #binary: string;
  constructor({ binary }: { binary: string }) {
    if (
      !isAbsolute(binary) ||
      resolve(binary) !== binary ||
      binary === "/" ||
      binary.includes("\0")
    ) {
      throw new BunkerError("invalid");
    }
    this.#binary = binary;
  }

  async request(input: CreationRequest, settings: RequestOptions = {}): Promise<CreationResult> {
    const { signal, timeoutMs = 15_000 } = settings;
    const port = process.env.BUNKER_CREATIONS_PORT || "4350";
    const home = process.env.HOME;
    const q = request.safeParse(input);
    if (
      !q.success ||
      !Number.isInteger(timeoutMs) ||
      timeoutMs < 1 ||
      timeoutMs > 15_000 ||
      !home ||
      !isAbsolute(home) ||
      !["4350", "4310", "14310"].includes(port)
    )
      throw new BunkerError("invalid");
    const deadline = performance.now() + timeoutMs;
    const env: NodeJS.ProcessEnv = { HOME: home, BUNKER_CREATIONS_PORT: port };
    const invoke = <T>(args: CreationRequest | { action: "launcher" }, schema: z.ZodType<T>) => {
      if (signal?.aborted) throw new BunkerError("cancelled");
      const remaining = Math.ceil(deadline - performance.now());
      if (remaining <= 0) throw new BunkerError("timeout");
      const payload = JSON.stringify({ version: 1, ...args });
      return new Promise<T>((resolve, reject) => {
        const child = execFile(
          this.#binary,
          ["creations", "request"],
          {
            encoding: "buffer",
            cwd: "/",
            shell: false,
            signal,
            timeout: remaining,
            killSignal: "SIGKILL",
            maxBuffer: 512 * 1024 + 1,
            env,
          },
          (err, stdout, stderr) => {
            if (signal?.aborted) return reject(new BunkerError("cancelled"));
            if (err) {
              if (err.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER")
                return reject(new BunkerError("protocol"));
              return reject(new BunkerError(err.killed ? "timeout" : "unavailable"));
            }
            try {
              if (!stderr.length) return resolve(decode(stdout, schema));
            } catch {
              /* Suppress untrusted CLI diagnostics. */
            }
            reject(new BunkerError("protocol"));
          },
        );
        child.stdin?.on("error", () => reject(new BunkerError("unavailable")));
        child.stdin?.end(payload);
      });
    };
    let profile: z.infer<typeof launcher> | undefined;
    if (q.data.action === "launch" || q.data.action === "launch_status") {
      const { BUNKER_CREATIONS_ORIGIN: origin, BUNKER_CREATIONS_DEPLOYMENT: deployment } =
        process.env;
      if (origin !== undefined || deployment !== undefined) {
        const override = pins.safeParse({ origin, deployment });
        if (!override.success) throw new BunkerError("invalid");
        env.BUNKER_CREATIONS_ORIGIN = override.data.origin;
        env.BUNKER_CREATIONS_DEPLOYMENT = override.data.deployment;
      }
      profile = await invoke({ action: "launcher" }, launcher);
      if (origin !== undefined && (profile.origin !== origin || profile.deployment !== deployment))
        throw new BunkerError("protocol");
      // Bind both CLI calls to one profile even if the saved file changes mid-request.
      env.BUNKER_CREATIONS_ORIGIN = profile.origin;
      env.BUNKER_CREATIONS_DEPLOYMENT = profile.deployment;
    }
    const value = await invoke(q.data, result);
    if (!matches(q.data, value, port, profile)) throw new BunkerError("protocol");
    return value;
  }
}
