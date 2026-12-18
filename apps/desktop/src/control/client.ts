import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { type ClientHttp2Session, connect } from "node:http2";
import { setTimeout as sleep } from "node:timers/promises";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import type { Connection, NodeStatus } from "@bunker/schemas";
import {
  type AvailabilityRole,
  type AvailabilityView,
  type LaunchView,
  type ProviderView,
  type ReviewView,
  type LocalPaperResult,
  type LocalPaperRoute,
  validLocalPaperInput,
  type PlanPreview,
  isManifestText,
} from "../bridge";
import {
  AcknowledgementSchema,
  AvailabilityRequestSchema,
  ChallengeRequestSchema,
  ChallengeResponseSchema,
  Control,
  DrainRequestSchema,
  HeaderSchema,
  InvokeRequestSchema,
  InvokeRequest_Route,
  LaunchSnapshotRequestSchema,
  PlanRequestSchema,
  StatusRequestSchema,
  StopRequestSchema,
  WatchRequestSchema,
} from "../generated/bunker/control/v1/control_pb";
import { decodeActivity, decodeStatus } from "../status";
import { decodeAvailability } from "./availability";
import { ControlError, connectPeer, endpoint, readCredential } from "./endpoint";
import { ActivityUnsupported, replies, unary } from "./grpc";
import { decodeLaunch } from "./launch";
import { decodeProvider } from "./provider";
import { decodeReview } from "./review";
import { decodeLocalPaper, PaperMissing } from "./local-paper";
import { PlanError, decodePlan } from "./plan";
import { AgentFailure } from "./agents";

const method = (rpc: { name: string }) => `/${Control.typeName}/${rpc.name}`;
const challengeMethod = method(Control.method.challenge);
const watchMillis = 10_000;
const maxAttempts = 12;

function createHeader(profile: string) {
  return create(HeaderSchema, {
    major: 1,
    profile,
    requestId: randomBytes(16).toString("hex"),
  });
}

function mac(key: Buffer, domain: string, ...parts: Uint8Array[]) {
  const h = createHmac("sha256", key).update(domain, "ascii");
  for (const part of parts) {
    const size = Buffer.alloc(4);
    size.writeUInt32BE(part.length);
    h.update(size).update(part);
  }
  return h.digest();
}

function authenticate(key: Buffer, challenge: Uint8Array, response: Buffer) {
  try {
    const proof = fromBinary(ChallengeResponseSchema, response);
    const now = BigInt(Math.floor(Date.now() / 1000));
    if (proof.$unknown?.length || !response.equals(toBinary(ChallengeResponseSchema, proof)))
      throw new ControlError("incompatible");
    if (
      proof.nonce.length !== 32 ||
      proof.serverProof.length !== 32 ||
      !proof.generation ||
      proof.expiresAtUnix <= now ||
      proof.expiresAtUnix > now + 15n
    )
      throw new ControlError("denied");
    const unsigned = create(ChallengeResponseSchema, {
      nonce: proof.nonce,
      generation: proof.generation,
      expiresAtUnix: proof.expiresAtUnix,
    });
    const expected = mac(
      key,
      "bunker/control/challenge/v1",
      challenge,
      toBinary(ChallengeResponseSchema, unsigned),
    );
    if (!timingSafeEqual(expected, proof.serverProof)) throw new ControlError("denied");
    return proof;
  } catch (error) {
    if (error instanceof ControlError) throw error;
    throw new ControlError("incompatible");
  }
}

export type LifecycleAction = "drain" | "stop";
type Request =
  | { kind: "getStatus" | "getActivity" }
  | { kind: "getAvailability"; expected: NodeStatus; role: AvailabilityRole }
  | { kind: "getLaunchSnapshot" | "getProviderStatus" | "getNodeReview"; expected: NodeStatus }
  | { kind: "queryLocalPaper"; expected: NodeStatus; route: LocalPaperRoute; value: string }
  | { kind: "plan"; manifestYaml: Uint8Array; expected: NodeStatus }
  | { kind: "watch" | "watchActivity"; previous: NodeStatus }
  | { kind: LifecycleAction; expected: NodeStatus };

function encodeRequest(request: Request, header: ReturnType<typeof createHeader>) {
  switch (request.kind) {
    case "getNodeReview":
    case "getProviderStatus":
    case "getActivity":
    case "getStatus":
      return toBinary(StatusRequestSchema, create(StatusRequestSchema, { header }));
    case "getAvailability":
      return toBinary(
        AvailabilityRequestSchema,
        create(AvailabilityRequestSchema, {
          header,
          generation: BigInt(request.expected.generation),
          standby: request.role === "standby",
        }),
      );
    case "queryLocalPaper":
      return toBinary(InvokeRequestSchema, create(InvokeRequestSchema, {
        header,
        generation: BigInt(request.expected.generation),
        route: request.route === "search" ? InvokeRequest_Route.SEARCH : InvokeRequest_Route.DOCUMENT,
        payload: new TextEncoder().encode(request.value),
      }));
    case "getLaunchSnapshot":
      return toBinary(
        LaunchSnapshotRequestSchema,
        create(LaunchSnapshotRequestSchema, {
          header,
          generation: BigInt(request.expected.generation),
        }),
      );
    case "plan":
      return toBinary(
        PlanRequestSchema,
        create(PlanRequestSchema, {
          header,
          manifestYaml: request.manifestYaml,
        }),
      );
    case "watchActivity":
    case "watch":
      return toBinary(
        WatchRequestSchema,
        create(WatchRequestSchema, {
          header,
          generation: BigInt(request.previous.generation),
          afterCursor: BigInt(request.previous.cursor),
        }),
      );
    case "drain":
      return toBinary(DrainRequestSchema, create(DrainRequestSchema, { header }));
    case "stop":
      return toBinary(StopRequestSchema, create(StopRequestSchema, { header }));
  }
}

export type OperationHeader = ReturnType<typeof createHeader>;

// Sign one request with a fresh challenge. The check runs on the daemon's
// authenticated generation before anything else is signed.
export async function sign(
  session: ClientHttp2Session,
  target: ReturnType<typeof endpoint>,
  role: "desktop" | "lifecycle",
  path: string,
  encode: (header: OperationHeader) => Uint8Array,
  check: (generation: bigint) => void = () => {},
) {
  const challenge = toBinary(
    ChallengeRequestSchema,
    create(ChallengeRequestSchema, {
      header: createHeader(target.profile),
      clientId: role,
    }),
  );
  const response = await unary(session, challengeMethod, challenge);
  const key = readCredential(target.dir, role);
  try {
    const proof = authenticate(key, challenge, response);
    check(proof.generation);
    const operation = createHeader(target.profile);
    operation.nonce = proof.nonce;
    operation.proof = mac(
      key,
      "bunker/control/request/v1",
      Buffer.from(path),
      proof.serverProof,
      encode(operation),
    );
    return {
      path,
      request: encode(operation),
      generation: proof.generation,
      requestId: operation.requestId,
    };
  } finally {
    key.fill(0);
  }
}

async function prepare(
  session: ClientHttp2Session,
  target: ReturnType<typeof endpoint>,
  request: Request,
) {
  const privileged = request.kind === "drain" || request.kind === "stop";
  const role = privileged ? "lifecycle" : "desktop";
  if (privileged && target.profile !== request.expected.profile) throw new ControlError("denied");
  const read =
    request.kind === "getNodeReview" ||
    request.kind === "getProviderStatus" ||
    request.kind === "getAvailability" ||
    request.kind === "plan" ||
    request.kind === "queryLocalPaper" ||
    request.kind === "getLaunchSnapshot";
  if (read && target.profile !== request.expected.profile) throw new PlanError("stale");
  return sign(
    session,
    target,
    role,
    method(Control.method[request.kind]),
    (header) => encodeRequest(request, header),
    (generation) => {
      if (privileged && String(generation) !== request.expected.generation)
        throw new ControlError("denied");
      if (read && String(generation) !== request.expected.generation) throw new PlanError("stale");
    },
  );
}

function snapshot(bytes: Buffer, profile: string, generation: bigint, activity: boolean) {
  try {
    const status = activity ? decodeActivity(bytes, profile) : decodeStatus(bytes, profile);
    if (status.capabilities !== 15 || status.generation !== String(generation))
      throw new ControlError("incompatible");
    return status;
  } catch {
    throw new ControlError("incompatible");
  }
}

// A boot shares one cursor across status and activity. A refreshed snapshot
// may repeat the last observation, but a watch must advance from its request.
// Losing the reservation breakdown at the same cursor is not an idle reading.
function checkPosition(previous: NodeStatus, next: NodeStatus, kind: "refresh" | "watch") {
  if (next.profile !== previous.profile) throw new ControlError("denied");
  if (next.generation !== previous.generation) {
    if (BigInt(next.generation) < BigInt(previous.generation))
      throw new ControlError("incompatible");
    return;
  }
  if (BigInt(next.cursor) > BigInt(previous.cursor)) return;
  if (
    kind === "watch" ||
    next.cursor !== previous.cursor ||
    next.state !== previous.state ||
    next.activeJobs !== previous.activeJobs ||
    next.reservedSlots !== previous.reservedSlots ||
    next.localPaper !== previous.localPaper ||
    next.connectedPeers !== previous.connectedPeers ||
    next.capabilities !== previous.capabilities
  )
    throw new ControlError("incompatible");
}

// Each attempt obtains a fresh challenge and signs its own exact method path.
// Never renegotiate a stream after it has sent data or retry a mutation.
async function activityOrLegacy<T>(read: (activity: boolean) => Promise<T>, signal: AbortSignal) {
  try {
    return await read(true);
  } catch (error) {
    if (!(error instanceof ActivityUnsupported)) throw error;
    if (signal.aborted) throw new ControlError("cancelled");
    return read(false);
  }
}

export async function withSession<T>(
  path: string,
  signal: AbortSignal,
  timeout: number,
  operation: (session: ClientHttp2Session, target: ReturnType<typeof endpoint>) => Promise<T>,
) {
  if (signal.aborted) throw new ControlError("cancelled");
  let session: ClientHttp2Session | undefined;
  let expired = false;
  const abort = () => session?.destroy();
  const watchdog = setTimeout(() => {
    expired = true;
    abort();
  }, timeout);
  signal.addEventListener("abort", abort, { once: true });
  try {
    const target = endpoint(path);
    session = connect("http://bunker.local", {
      createConnection: () => connectPeer(target.socket),
      settings: { enablePush: false, maxHeaderListSize: 4096 },
      maxSessionMemory: 1,
    });
    session.on("error", abort);
    const result = await operation(session, target);
    if (signal.aborted) throw new ControlError("cancelled");
    if (expired) throw new ControlError("timeout");
    return result;
  } catch (error) {
    if (signal.aborted) throw new ControlError("cancelled");
    if (expired) throw new ControlError("timeout");
    if (error instanceof ControlError || error instanceof PlanError || error instanceof AgentFailure) throw error;
    if (
      error instanceof Error &&
      "code" in error &&
      ["EACCES", "EPERM", "ELOOP"].includes(String(error.code))
    )
      throw new ControlError("denied");
    throw new ControlError("unavailable");
  } finally {
    clearTimeout(watchdog);
    signal.removeEventListener("abort", abort);
    session?.destroy();
  }
}

export function getStatus(path: string, signal: AbortSignal) {
  return withSession(path, signal, 4000, async (session, target) => {
    return activityOrLegacy(async (activity) => {
      const signed = await prepare(session, target, {
        kind: activity ? "getActivity" : "getStatus",
      });
      return snapshot(
        await unary(session, signed.path, signed.request),
        target.profile,
        signed.generation,
        activity,
      );
    }, signal);
  });
}

export function getProviderStatus(path: string, expected: NodeStatus, signal: AbortSignal): Promise<ProviderView> {
  return readNode(path, expected, signal, "getProviderStatus", decodeProvider);
}

export function getNodeReview(path: string, expected: NodeStatus, signal: AbortSignal): Promise<ReviewView> {
  return readNode(path, expected, signal, "getNodeReview", decodeReview);
}

async function readNode<T extends ProviderView | ReviewView>(
  path: string, expected: NodeStatus, signal: AbortSignal,
  kind: "getNodeReview" | "getProviderStatus",
  decode: (bytes: Buffer, profile: string, generation: bigint) => T,
): Promise<T | Extract<ProviderView,{ok:false}>> {
  if (expected.capabilities !== 15) return { ok: false, error: "denied" };
  try {
    return await withSession(path, signal, 4000, async (session, target) => {
      const signed = await prepare(session, target, { kind, expected });
      return decode(await unary(session, signed.path, signed.request), target.profile, signed.generation);
    });
  } catch (error) {
    if (error instanceof ControlError || error instanceof PlanError)
      return { ok: false, error: error.state === "cancelled" ? "stale" : error.state };
    return { ok: false, error: "unavailable" };
  }
}

// Only the daemon selects the deployment. Never retry under a different
// method or credential when the operator has disabled desktop disclosure.
export async function getAvailability(
  path: string,
  expected: NodeStatus,
  signal: AbortSignal,
  role: AvailabilityRole,
): Promise<AvailabilityView> {
  if (expected.capabilities !== 15) return { ok: false, error: "denied" };
  try {
    return await withSession(path, signal, 4000, async (session, target) => {
      const signed = await prepare(session, target, {
        kind: "getAvailability",
        expected,
        role,
      });
      return decodeAvailability(
        await unary(session, signed.path, signed.request),
        target.profile,
        signed.generation,
        signed.requestId,
        role,
      );
    });
  } catch (error) {
    if (error instanceof ControlError || error instanceof PlanError)
      return {
        ok: false,
        error: error.state === "cancelled" ? "stale" : error.state,
      };
    return { ok: false, error: "unavailable" };
  }
}

export async function queryLocalPaper(
  path: string, expected: NodeStatus, signal: AbortSignal, route: LocalPaperRoute, value: string,
): Promise<LocalPaperResult> {
  if (expected.capabilities !== 15 || !expected.localPaper || expected.state !== "ready")
    return { ok: false, error: "denied" };
  if (!validLocalPaperInput(route, value)) return { ok: false, error: "invalid" };
  try {
    return await withSession(path, signal, 5000, async (session, target) => {
      const signed = await prepare(session, target, { kind: "queryLocalPaper", expected, route, value });
      return decodeLocalPaper(await unary(session, signed.path, signed.request),
        route, target.profile, signed.generation, signed.requestId);
    });
  } catch (error) {
    if (error instanceof PaperMissing && route === "document") return { ok: false, error: "missing" };
    if (error instanceof ControlError || error instanceof PlanError)
      return { ok: false, error: error.state === "cancelled" ? "stale" : error.state };
    return { ok: false, error: "unavailable" };
  }
}

export async function getLaunch(
  path: string,
  expected: NodeStatus,
  signal: AbortSignal,
): Promise<LaunchView> {
  if (expected.capabilities !== 15) return { ok: false, error: "denied" };
  try {
    return await withSession(path, signal, 4000, async (session, target) => {
      const signed = await prepare(session, target, {
        kind: "getLaunchSnapshot",
        expected,
      });
      return decodeLaunch(
        await unary(session, signed.path, signed.request),
        target.profile,
        signed.generation,
        signed.requestId,
      );
    });
  } catch (error) {
    if (error instanceof ControlError || error instanceof PlanError)
      return {
        ok: false,
        error: error.state === "cancelled" ? "stale" : error.state,
      };
    return { ok: false, error: "unavailable" };
  }
}

// A single authenticated, caller-scoped preview. No retries, path resolution
// from YAML or approval operation. Return only closed projections to IPC.
export async function previewPlan(
  path: string,
  manifestYaml: string,
  expected: NodeStatus,
  signal: AbortSignal,
): Promise<PlanPreview> {
  if (!isManifestText(manifestYaml)) return { ok: false, error: "invalid" };
  if (expected.capabilities !== 15) return { ok: false, error: "denied" };
  try {
    return await withSession<PlanPreview>(path, signal, 4000, async (session, target) => {
      const signed = await prepare(session, target, {
        kind: "plan",
        expected,
        manifestYaml: Buffer.from(manifestYaml),
      });
      const result = decodePlan(await unary(session, signed.path, signed.request));
      return {
        ok: true,
        profile: target.profile,
        generation: String(signed.generation),
        ...result,
      };
    });
  } catch (error) {
    if (error instanceof ControlError || error instanceof PlanError)
      return {
        ok: false,
        error: error.state === "cancelled" ? "stale" : error.state,
      };
    return { ok: false, error: "unavailable" };
  }
}

export function watchStatus(
  path: string,
  previous: NodeStatus,
  receive: (status: NodeStatus) => void,
  signal: AbortSignal,
) {
  return withSession(path, signal, 13000, async (session, target) => {
    if (previous.profile !== target.profile) throw new ControlError("denied");
    return activityOrLegacy(async (activity) => {
      const signed = await prepare(session, target, {
        kind: activity ? "watchActivity" : "watch",
        previous,
      });
      if (signed.generation < BigInt(previous.generation)) throw new ControlError("incompatible");
      // Rotate locally before the gRPC deadline. An idle watch may never send
      // initial headers and grpc-go can reset the stream when its timer expires.
      let renewal = false;
      const timer = setTimeout(() => {
        renewal = true;
        session.destroy();
      }, watchMillis);
      try {
        let last = previous;
        for await (const bytes of replies(
          session,
          signed.path,
          signed.request,
          watchMillis + 1000,
        )) {
          const next = snapshot(bytes, target.profile, signed.generation, activity);
          checkPosition(last, next, "watch");
          last = next;
          if (!signal.aborted) receive(next);
        }
      } catch (error) {
        if (renewal && (!(error instanceof ControlError) || error.state === "unavailable")) return;
        throw error;
      } finally {
        clearTimeout(timer);
      }
      if (!renewal) throw new ControlError("unavailable");
    }, signal);
  });
}

// Invoked only by native menus after explicit user confirmation. Never
// retry an operation if the acknowledgement is lost or the daemon changes.
export function lifecycle(
  path: string,
  kind: LifecycleAction,
  expected: NodeStatus,
  signal: AbortSignal,
) {
  return withSession(path, signal, 4000, async (session, target) => {
    if (kind !== "drain" && kind !== "stop") throw new ControlError("denied");
    const signed = await prepare(session, target, { kind, expected });
    const reply = await unary(session, signed.path, signed.request);
    const wanted = create(AcknowledgementSchema, {
      requestId: signed.requestId,
    });
    if (!reply.equals(toBinary(AcknowledgementSchema, wanted)))
      throw new ControlError("incompatible");
  });
}

// The status channel only polls this in-memory projection. A preview uses
// its own bounded call and can neither select a profile nor start a watcher.
export async function monitor(
  path: string,
  publish: (state: Connection) => void,
  signal: AbortSignal,
) {
  let failures = 0;
  let previous: NodeStatus | undefined;
  function online(status: NodeStatus) {
    previous = status;
    publish({ state: "online", status });
  }
  while (!signal.aborted) {
    try {
      // Refresh status on renewal as well as on reconnect. A stale snapshot
      // must never remain online after an auth or transport failure.
      const current = await getStatus(path, signal);
      if (previous) checkPosition(previous, current, "refresh");
      if (signal.aborted) return;
      online(current);
      const started = performance.now();
      await watchStatus(path, current, online, signal);
      if (performance.now() - started >= watchMillis - 100) failures = 0;
    } catch (error) {
      if (signal.aborted) return;
      const state = error instanceof ControlError ? error.state : "unavailable";
      if (state === "cancelled") return;
      if ((state === "timeout" || state === "unavailable") && ++failures >= maxAttempts) {
        publish({ state: "paused" });
        return;
      }
      publish({ state });
      if (state === "native" || state === "denied" || state === "incompatible") return;
      const delay = Math.min(5000, 250 * 2 ** (failures - 1));
      await sleep(delay, undefined, { signal }).catch(() => undefined);
    }
  }
}
