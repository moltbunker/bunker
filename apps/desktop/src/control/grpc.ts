import type { ClientHttp2Session, IncomingHttpHeaders, IncomingHttpStatusHeader } from "node:http2";
import { Control } from "../generated/bunker/control/v1/control_pb";
import { AgentFailure, agentMethods, agentRefusal, agentReplyLimits } from "./agents";
import { availabilityMethod, maxAvailabilityReply } from "./availability";
import { ControlError } from "./endpoint";
import { maxPaperReply, localPaperMethod, PaperMissing } from "./local-paper";
import { launchMethod, maxLaunchReply } from "./launch";
import { providerMethod, providerControlMethod, maxProviderReply } from "./provider";
import { reviewMethod, maxReviewReply } from "./review";
import { PlanError, maxPlanReply, planMethod } from "./plan";

// Allocate a bounded body only once after validating its complete header.
// Fragmented input must not repeatedly copy an entire plan.
export class Frames {
  private readonly header = Buffer.alloc(5);
  private headerBytes = 0;
  private body: Buffer | undefined;
  private bodyBytes = 0;

  constructor(private readonly method = "") {}

  *read(bytes: Buffer) {
    let offset = 0;
    while (offset < bytes.length) {
      if (!this.body) {
        const n = bytes.copy(this.header, this.headerBytes, offset);
        this.headerBytes += n;
        offset += n;
        if (this.headerBytes < 5) break;
        const size = this.header.readUInt32BE(1);
        const limit =
          this.method === planMethod
            ? maxPlanReply
            : this.method === launchMethod
              ? maxLaunchReply
              : this.method === availabilityMethod
                ? maxAvailabilityReply
                : this.method === localPaperMethod
                  ? maxPaperReply
                  : this.method === providerMethod || this.method === providerControlMethod
                    ? maxProviderReply
                    : this.method === reviewMethod
                      ? maxReviewReply
                      : (agentReplyLimits.get(this.method) ?? 128);
        if (this.header[0] !== 0 || !size || size > limit) throw new ControlError("incompatible");
        this.headerBytes = 0;
        this.body = Buffer.alloc(size);
      }
      const n = bytes.copy(this.body, this.bodyBytes, offset);
      this.bodyBytes += n;
      offset += n;
      if (this.bodyBytes === this.body.length) {
        const message = this.body;
        this.body = undefined;
        this.bodyBytes = 0;
        yield message;
      }
    }
  }
  finish() {
    if (this.headerBytes || this.body) throw new ControlError("incompatible");
  }
}

// A legacy daemon can decline an activity RPC before sending any messages.
// No other method or error can authorize a retry with a different schema.
export class ActivityUnsupported extends ControlError {
  constructor() {
    super("incompatible");
  }
}

const activityMethods = new Set(
  [Control.method.getActivity, Control.method.watchActivity].map(
    (rpc) => `/${Control.typeName}/${rpc.name}`,
  ),
);

export class BuildFailure extends AgentFailure {
  constructor(readonly stage: string) { super("state"); }
}

function requireSuccess(code: IncomingHttpHeaders[string], method: string, count: number) {
  if (code === "12" && count === 0 && activityMethods.has(method)) throw new ActivityUnsupported();
  if ((method === launchMethod || method === availabilityMethod || method === reviewMethod) && code === "9")
    throw new ControlError("unavailable");
  if (code === "1" && count === 0 && (method === agentMethods.openOwner ||
      method === agentMethods.approveRelease || method === agentMethods.approveActivation))
    throw new ControlError("cancelled");
  const refusal = agentReplyLimits.has(method) && agentRefusal(code);
  if (refusal) throw refusal;
  if (method === reviewMethod && code === "8") throw new PlanError("busy");
  if (method === localPaperMethod && code === "5" && count === 0) throw new PaperMissing();
  if (method === planMethod || method === localPaperMethod) {
    if (code === "3") throw new PlanError("invalid");
    if (code === "8") throw new PlanError("busy");
  }
  switch (code) {
    case "0":
      return;
    case "4":
      throw new ControlError("timeout");
    case "7":
    case "16":
      throw new ControlError("denied");
    case "8":
    case "14":
      throw new ControlError("unavailable");
    default:
      throw new ControlError("incompatible");
  }
}

// The authority is synthetic. The session can only be opened using an
// already authenticated Unix descriptor. No redirects, retries or resolver.
export async function* replies(
  session: ClientHttp2Session,
  method: string,
  request: Uint8Array,
  timeout: number,
) {
  const stream = session.request({
    ":method": "POST",
    ":path": method,
    "content-type": "application/grpc+proto",
    te: "trailers",
    "grpc-timeout": `${timeout}m`,
  });
  let headers: (IncomingHttpHeaders & IncomingHttpStatusHeader) | undefined;
  let trailers: IncomingHttpHeaders | undefined;
  stream.once("response", (response) => {
    headers = response;
  });
  stream.once("trailers", (received) => {
    trailers = received;
  });
  const body = Buffer.alloc(5 + request.length);
  body.writeUInt32BE(request.length, 1);
  body.set(request, 5);
  stream.end(body);

  function checkHeaders() {
    const encoding = headers?.["grpc-encoding"];
    if (
      headers?.[":status"] !== 200 ||
      !["application/grpc", "application/grpc+proto"].includes(headers["content-type"] ?? "") ||
      (encoding !== undefined && encoding !== "identity")
    )
      throw new ControlError("incompatible");
  }

  const frames = new Frames(method);
  let count = 0;
  try {
    for await (const bytes of stream) {
      checkHeaders();
      if (headers?.["grpc-status"] !== undefined) throw new ControlError("incompatible");
      for (const payload of frames.read(bytes)) {
        // Bound event work per renewal even if the local peer floods the stream.
        if (++count > 1024) throw new ControlError("incompatible");
        yield payload;
      }
    }
    if (!headers) throw new ControlError("unavailable");
    checkHeaders();
    frames.finish();
    if (trailers && headers["grpc-status"] !== undefined) throw new ControlError("incompatible");
    if (!trailers && headers["grpc-status"] === undefined) throw new ControlError("unavailable");
    const meta = trailers ?? headers;
    const stage = meta["grpc-message"];
    if (method === "/bunker.control.v1.Control/BuildAgent" && count === 0 &&
        (meta["grpc-status"] === "9" || meta["grpc-status"] === "8") &&
        typeof stage === "string" && /^wasm_create_[a-z]{1,14}$/.test(stage))
      throw new BuildFailure(stage);
    requireSuccess(meta["grpc-status"], method, count);
  } finally {
    stream.destroy();
  }
}

export async function unary(
  session: ClientHttp2Session,
  method: string,
  request: Uint8Array,
  timeout = 2000,
) {
  let result: Buffer | undefined;
  for await (const payload of replies(session, method, request, timeout)) {
    if (result) throw new ControlError("incompatible");
    result = payload;
  }
  if (!result) throw new ControlError("incompatible");
  return result;
}
