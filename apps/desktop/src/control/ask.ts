import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { type AskAnswer, type AskRequest, askReply, maxAskBytes, publicText, validAsk } from "../ask-bridge";
import { type AgentAnswer, AgentAnswerSchema, QueryAgentRequestSchema } from "../generated/bunker/control/v1/control_pb";
import type { WasmFleet } from "../wasm-bridge";
import type { AgentSession } from "./agent-client";
import { AgentFailure, agentMethods } from "./agents";
import { sign, withSession } from "./client";
import { ControlError } from "./endpoint";
import { unary } from "./grpc";

export function canAsk(fleet: WasmFleet, q: AskRequest) {
  return fleet.agent === q.agent && fleet.release === q.release && fleet.routes.includes(q.route) &&
    fleet.running && fleet.active && fleet.expires > Date.now() / 1000;
}

const hex = (value: Uint8Array) => Buffer.from(value).toString("hex");

function decode(raw: Buffer, requestId: string, fleet: WasmFleet, q: AskRequest): AskAnswer {
  const invalid = new ControlError("incompatible");
  if (!raw.length || raw.length > maxAskBytes + 512) throw invalid;
  let answer: AgentAnswer;
  try {
    answer = fromBinary(AgentAnswerSchema, raw, { readUnknownFields: false });
    if (!raw.equals(toBinary(AgentAnswerSchema, answer))) throw invalid;
  } catch {
    throw invalid;
  }
  const { slot, activation, reply } = answer;
  const provider = hex(answer.provider);
  const target = fleet.slots[slot - 1];
  if (answer.requestId !== requestId || hex(answer.agent) !== q.agent || hex(answer.release) !== q.release ||
      activation.length !== 32 || !activation.some(Boolean) || !target || target.slot !== slot ||
      (provider !== target.provider && provider !== target.spare) || reply === undefined || reply.length > maxAskBytes)
    throw invalid;
  // A binary reply is a successful query. Send only its length to this text UI.
  let text: string | undefined;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(reply);
  } catch { /* Non-UTF-8 response. */ }
  const checked = askReply({
    ok: true, agent: q.agent, release: q.release, route: q.route, provider, slot, bytes: reply.length,
    ...(publicText(text) ? { reply: text } : {}),
  });
  if (!checked.ok) throw invalid;
  return checked;
}

// Use a separate lifecycle credential, only after the native public-send
// confirmation. The daemon selects a clone and may use a signed spare.
export async function queryAgent(
  profile: string, expected: AgentSession, fleet: WasmFleet, q: AskRequest, signal: AbortSignal, current: () => boolean,
): Promise<AskAnswer> {
  const check = (generation: bigint) => {
    if (signal.aborted) throw new ControlError("cancelled");
    if (generation !== expected.generation || !current() || !canAsk(fleet, q)) throw new AgentFailure("state");
  };
  if (!validAsk(q)) throw new AgentFailure("invalid");
  check(expected.generation);
  return withSession(profile, signal, 32_000, async (session, target) => {
    if (target.profile !== expected.profile) throw new AgentFailure("state");
    const signed = await sign(session, target, "lifecycle", agentMethods.ask, header =>
      toBinary(QueryAgentRequestSchema, create(QueryAgentRequestSchema, {
        header, agent: Buffer.from(q.agent, "hex"), release: Buffer.from(q.release, "hex"),
        route: q.route, input: Buffer.from(q.input, "utf8"),
      })), check);
    try {
      check(signed.generation);
      const raw = await unary(session, signed.path, signed.request, 30_000);
      check(signed.generation);
      return decode(raw, signed.requestId, fleet, q);
    } finally {
      signed.request.fill(0);
    }
  });
}
