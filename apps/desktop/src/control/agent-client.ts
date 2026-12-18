import { type MessageInitShape, create, toBinary } from "@bufbuild/protobuf";
import {
  AgentRequestSchema,
  ChangeAgentRequestSchema,
  ChangeAgentRequest_Change,
  DeploymentTermsRequestSchema,
  PrepareAgentRequestSchema,
  StatusRequestSchema,
} from "../generated/bunker/control/v1/control_pb";
import type { WasmFleet } from "../wasm-bridge";
import {
  type AgentDraftRecord, type AgentListing, type AgentProofRecord, agentMethods, decodeAgentReply, decodeAgents, decodePrepared, decodeProof, decodeTerms,
} from "./agents";
import { type OperationHeader, sign, withSession } from "./client";
import { ControlError } from "./endpoint";
import { unary } from "./grpc";

const changeMillis = 15_000;
const bytes = (value: string) => Buffer.from(value, "hex");

// Read with the desktop key. Every other call uses the separate lifecycle key
// and follows a native confirmation. A change is sent once and never retried.
async function call<T>(
  profile: string,
  signal: AbortSignal,
  method: string,
  encode: (header: OperationHeader) => Uint8Array,
  decode: (reply: Buffer, requestId: string, generation: bigint, profile: string) => T,
  proposal?: { generation: bigint; profile: string },
) {
  const reading = method === agentMethods.list;
  const timeout = reading ? 4000 : changeMillis;
  return withSession(profile, signal, timeout + 1000, async (session, target) => {
    const signed = await sign(session, target, reading ? "desktop" : "lifecycle", method, encode);
    if (proposal && (signed.generation !== proposal.generation || target.profile !== proposal.profile))
      throw new ControlError("incompatible");
    const reply = await unary(session, signed.path, signed.request, timeout);
    return decode(reply, signed.requestId, signed.generation, target.profile);
  });
}

export function listAgents(profile: string, signal: AbortSignal): Promise<AgentListing> {
  return call(profile, signal, agentMethods.list,
    (header) => toBinary(StatusRequestSchema, create(StatusRequestSchema, { header })),
    (reply, _id, generation, target) => decodeAgents(reply, target, generation));
}

export type AgentBuild = {
  name: string; buildDir: string; component: string; receipt: string; owner: string; input: string;
};

export async function prepareAgent(profile: string, signal: AbortSignal, build: AgentBuild): Promise<AgentDraftRecord> {
  const terms = await call(profile, signal, agentMethods.terms,
    (header) => toBinary(DeploymentTermsRequestSchema, create(DeploymentTermsRequestSchema, { header, scope: "trial" })),
    decodeTerms);
  const body = {
    name: build.name, buildDir: build.buildDir, component: bytes(build.component), receipt: bytes(build.receipt),
    owner: bytes(build.owner), input: new TextEncoder().encode(build.input), seconds: terms.seconds, memoryBytes: terms.memoryBytes,
  } satisfies MessageInitShape<typeof PrepareAgentRequestSchema>;
  const draft = await call(profile, signal, agentMethods.prepare,
    (header) => toBinary(PrepareAgentRequestSchema, create(PrepareAgentRequestSchema, { header, ...body })), decodePrepared, terms);
  const { fleet } = draft;
  if (fleet.name !== build.name || fleet.component !== build.component || fleet.owner !== build.owner ||
      fleet.expires - fleet.created !== terms.seconds)
    throw new ControlError("incompatible");
  return draft;
}

export function existingTerms(profile: string, signal: AbortSignal, fleet: WasmFleet) {
  return call(profile, signal, agentMethods.terms,
    (header) => toBinary(DeploymentTermsRequestSchema, create(DeploymentTermsRequestSchema, {
      header, scope: "existing", agent: bytes(fleet.agent), release: bytes(fleet.release),
    })),
    (reply, id, generation, target) => decodeTerms(reply, id, generation, target, fleet));
}

function same(fleet: WasmFleet, result: WasmFleet) {
  if (result.agent !== fleet.agent || result.release !== fleet.release || result.owner !== fleet.owner ||
      result.component !== fleet.component) throw new ControlError("incompatible");
  return result;
}

export function proveAgent(profile: string, signal: AbortSignal, fleet: WasmFleet): Promise<AgentProofRecord> {
  return call(profile, signal, agentMethods.prove,
    (header) => toBinary(AgentRequestSchema, create(AgentRequestSchema, {
      header, agent: bytes(fleet.agent), release: bytes(fleet.release),
    })),
    (reply, id) => decodeProof(reply, id, fleet.agent, fleet.release));
}

const changes = {
  start: ChangeAgentRequest_Change.START,
  stop: ChangeAgentRequest_Change.STOP,
  restart: ChangeAgentRequest_Change.RESTART,
  remove: ChangeAgentRequest_Change.REMOVE,
};

export async function changeAgent(
  profile: string, signal: AbortSignal, fleet: WasmFleet, change: keyof typeof changes, slot = 0,
) {
  return same(fleet, await call(profile, signal, agentMethods.change,
    (header) => toBinary(ChangeAgentRequestSchema, create(ChangeAgentRequestSchema, {
      header, agent: bytes(fleet.agent), release: bytes(fleet.release), change: changes[change], slot,
    })), (reply, id) => decodeAgentReply(reply, id)));
}
