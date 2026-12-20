import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  OpenOwnerRequestSchema, OpenOwnerRequest_Action, OwnerAgentRequestSchema, OwnerReplySchema,
} from "../generated/bunker/control/v1/control_pb";
import type { WasmFleet } from "../wasm-bridge";
import type { AgentSession } from "./agent-client";
import { agentMethods, decodeAgentReply } from "./agents";
import { type OperationHeader, sign, withSession } from "./client";
import { ControlError } from "./endpoint";
import { unary } from "./grpc";

// The native owner may take 90 seconds to respond. Keep that budget separate
// from other control calls and never retry a decision automatically.
const promptMillis = 125_000;

async function request<T>(
  profile: string, signal: AbortSignal, method: string,
  encode: (header: OperationHeader) => Uint8Array, decode: (raw: Buffer, requestId: string, generation: bigint) => T,
  expected?: AgentSession,
) {
  return withSession(profile, signal, promptMillis + 1000, async (session, target) => {
    const signed = await sign(session, target, "lifecycle", method, encode);
    if (expected && (signed.generation !== expected.generation || target.profile !== expected.profile))
      throw new ControlError("incompatible");
    const raw = await unary(session, signed.path, signed.request, promptMillis);
    return decode(raw, signed.requestId, signed.generation);
  });
}

export function decodeOwner(raw: Buffer, requestId: string) {
  try {
    const reply = fromBinary(OwnerReplySchema, raw, { readUnknownFields: false });
    if (reply.requestId === requestId && reply.owner.length === 32 && reply.owner.some(Boolean) &&
        raw.equals(toBinary(OwnerReplySchema, reply))) return Buffer.from(reply.owner).toString("hex");
  } catch {
    // The renderer never receives diagnostics or unexpected fields.
  }
  throw new ControlError("incompatible");
}

export function openOwner(
  profile: string, signal: AbortSignal, selection: string, createNew: boolean, expected?: AgentSession,
) {
  const action = createNew ? OpenOwnerRequest_Action.CREATE : OpenOwnerRequest_Action.OPEN;
  return request(profile, signal, agentMethods.openOwner,
    (header) => toBinary(OpenOwnerRequestSchema, create(OpenOwnerRequestSchema, { header, action, selection })),
    (raw, id, generation) => ({ key: decodeOwner(raw, id), generation }), expected);
}

// The client names the release and the digest the owner just reviewed.
// Only the daemon supplies the actual release or the fresh proof packet.
export async function approveAgent(
  profile: string, signal: AbortSignal, fleet: WasmFleet, activation?: string, expected?: AgentSession,
) {
  const method = activation === undefined ? agentMethods.approveRelease : agentMethods.approveActivation;
  const result = await request(profile, signal, method,
    (header) => toBinary(OwnerAgentRequestSchema, create(OwnerAgentRequestSchema, {
      header, agent: Buffer.from(fleet.agent, "hex"), release: Buffer.from(fleet.release, "hex"),
      owner: Buffer.from(fleet.owner, "hex"), decision: Buffer.from(activation ?? fleet.component, "hex"),
    })), (raw, id) => decodeAgentReply(raw, id, activation), expected);
  if (result.agent !== fleet.agent || result.owner !== fleet.owner || result.release !== fleet.release ||
      result.component !== fleet.component || result.siteUrl !== fleet.siteUrl ||
      result.created !== fleet.created || result.expires !== fleet.expires ||
      result.state === "prepared" || (activation !== undefined && !result.active))
    throw new ControlError("incompatible");
  return result;
}
