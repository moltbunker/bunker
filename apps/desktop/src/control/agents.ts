import { createHash } from "node:crypto";
import { fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  type Agent,
  AgentEvent_Kind,
  AgentListSchema,
  AgentProofSchema,
  AgentReplySchema,
  Agent_State,
  Clone_State,
  Control,
  DeploymentTermsReplySchema,
  PreparedAgentSchema,
} from "../generated/bunker/control/v1/control_pb";
import {
  type AgentEvent, type WasmFleet, agentEventKinds, agentStates, cloneProblems, cloneStates, validEvents, validFleet,
} from "../wasm-bridge";
import { ControlError } from "./endpoint";
import { trialSeconds } from "../wasm-setup";
import { maxAskBytes } from "../ask-bridge";

const path = (rpc: { name: string }) => `/${Control.typeName}/${rpc.name}`;
export const agentMethods = {
  ask: path(Control.method.queryAgent),
  payment: path(Control.method.localPayment),
  list: path(Control.method.listAgents),
  openOwner: path(Control.method.openOwner),
  approveRelease: path(Control.method.approveAgentRelease),
  approveActivation: path(Control.method.approveAgentActivation),
  terms: path(Control.method.getDeploymentTerms),
  prepare: path(Control.method.prepareAgent),
  prove: path(Control.method.proveAgent),
  change: path(Control.method.changeAgent),
} as const;

// The same bounds as the daemon applies to its own replies.
export const agentReplyLimits = new Map<string, number>([
  [agentMethods.ask, maxAskBytes + 512],
  [agentMethods.payment, 6144],
  [agentMethods.list, 512 * 1024],
  [agentMethods.openOwner, 256],
  [agentMethods.approveRelease, 4096],
  [agentMethods.approveActivation, 4096],
  [path(Control.method.buildAgent), 270 * 1024],
  [path(Control.method.testBuild), 270 * 1024],
  [path(Control.method.inspectBuild), 5 * 1024],
  [path(Control.method.getBuildStatus), 12 * 1024],
  [agentMethods.terms, 512],
  [agentMethods.prepare, 16 * 1024],
  [agentMethods.prove, 16 * 1024],
  [agentMethods.change, 4096],
]);

export type AgentFailureCode = "missing" | "state" | "invalid" | "busy" | "unsupported";

// The daemon answered and refused. Nothing else about the refusal is kept.
export class AgentFailure extends Error {
  constructor(readonly code: AgentFailureCode) {
    super(code);
  }
}

export function agentRefusal(status: unknown): AgentFailure | undefined {
  switch (status) {
    case "3": return new AgentFailure("invalid");
    case "5": return new AgentFailure("missing");
    case "8": return new AgentFailure("busy");
    case "9": return new AgentFailure("state");
    case "12": return new AgentFailure("unsupported");
  }
}

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

// Verify the daemon's exact name before showing it in a signing prompt.
// The two word lists and the full unpadded base32 digest match site.Host.
function siteUrl(agent: Agent) {
  const first = "blue bold calm cool dawn deep fair fast gold grey high jade pink soft warm wild".split(" ");
  const second = "arch bird cove dune fern glen hill lake moon pine reef rock star tree wave wood".split(" ");
  const hash = createHash("sha256").update("bunker/site-name/v1\0").update(agent.owner).update(agent.id).digest();
  const bits = BigInt(`0x${hex(hash)}`) << 4n;
  let suffix = "";
  for (let shift = 255n; shift >= 0n; shift -= 5n) {
    suffix += "abcdefghijklmnopqrstuvwxyz234567"[Number((bits >> shift) & 31n)];
  }
  const tag = hash.readUInt8(0);
  return `https://${first[tag >> 4]}-${second[tag & 15]}-${suffix}.moltbunker.dev/`;
}

function fleet(agent: Agent | undefined): WasmFleet {
  if (!agent) throw new ControlError("incompatible");
  if (agent.siteUrl && agent.siteUrl !== siteUrl(agent)) throw new ControlError("incompatible");
  const state = agentStates.find((name) => Agent_State[agent.state] === name.toUpperCase());
  const running = state !== "prepared" && state !== "stopped" && state !== "expired";
  const value = {
    name: agent.name,
    state,
    owner: hex(agent.owner),
    release: hex(agent.release),
    component: hex(agent.component),
    agent: hex(agent.id),
    routes: [...agent.routes],
    ...(agent.siteUrl && { siteUrl: agent.siteUrl }),
    source: agent.source,
    follow: agent.follow,
    update: agent.update,
    updateBuilt: agent.updateBuilt,
    created: Number(agent.createdUnix),
    expires: Number(agent.expiresUnix),
    active: agent.activation.length > 0,
    hosting: {
      nodes: agent.dataNodes, epoch: Number(agent.dataEpoch),
      holders: agent.dataHolders, confirmed: agent.dataTold,
    },
    running,
    slots: agent.clones.map((clone) => ({
      slot: clone.slot,
      provider: hex(clone.provider),
      spare: hex(clone.spare),
      state: cloneStates.find((name) => Clone_State[clone.state] === name.toUpperCase()),
      replacement: clone.replacement,
      restarts: clone.restarts,
      problem: cloneProblems[clone.problem],
    })),
  };
  if (!validFleet(value)) throw new ControlError("incompatible");
  return value;
}

export function siteReview(fleet: WasmFleet): string[] {
  if (!fleet.siteUrl) return [];
  return [`Assigned web address\n${fleet.siteUrl}\nAssigning a name does not publish this website.`];
}

// Reject anything that doesn't encode back to the exact bytes we received.
function exact<T>(raw: Buffer, read: () => { value: T; bytes: Uint8Array }): T {
  try {
    const { value, bytes } = read();
    if (!raw.length || !raw.equals(bytes)) throw new ControlError("incompatible");
    return value;
  } catch {
    throw new ControlError("incompatible");
  }
}

export type AgentListing = { fleets: WasmFleet[]; events: AgentEvent[]; generation: bigint };

export function decodeAgents(raw: Buffer, profile: string, generation: bigint): AgentListing {
  const list = exact(raw, () => {
    const value = fromBinary(AgentListSchema, raw, { readUnknownFields: false });
    return { value, bytes: toBinary(AgentListSchema, value) };
  });
  if (list.profile !== profile || !generation || list.generation !== generation || !list.cursor || list.agents.length > 64)
    throw new ControlError("incompatible");
  const agents = list.agents.map(fleet);
  if (new Set(agents.map((a) => a.agent)).size !== agents.length) throw new ControlError("incompatible");
  const events = list.events.map((event) => ({
    at: Number(event.atUnix),
    kind: agentEventKinds[event.kind - AgentEvent_Kind.CLONE_ALIVE],
    agent: hex(event.agent),
    name: event.name,
    slot: event.slot,
    spare: event.spare,
  }));
  if (!validEvents(events)) throw new ControlError("incompatible");
  return { fleets: agents, events, generation };
}

export function decodeAgentReply(raw: Buffer, requestId: string, activation?: string): WasmFleet {
  const reply = exact(raw, () => {
    const value = fromBinary(AgentReplySchema, raw, { readUnknownFields: false });
    return { value, bytes: toBinary(AgentReplySchema, value) };
  });
  if (reply.requestId !== requestId || (activation !== undefined &&
      (!reply.agent || hex(reply.agent.activation) !== activation))) throw new ControlError("incompatible");
  return fleet(reply.agent);
}

export type AgentDraftRecord = { fleet: WasmFleet; payload: Buffer };

export function decodeTerms(raw: Buffer, requestId: string, generation: bigint, profile: string, existing?: WasmFleet, paidSeconds?: number) {
  const terms = exact(raw, () => {
    const value = fromBinary(DeploymentTermsReplySchema, raw, { readUnknownFields: false });
    return { value, bytes: toBinary(DeploymentTermsReplySchema, value) };
  });
  if (!generation || terms.requestId !== requestId || terms.generation !== generation || terms.profile !== profile ||
      terms.releasePayload.length || (terms.localEvm
        ? !/^[1-9][0-9]{0,77}$/.test(terms.pricePerSlotWei) || BigInt(terms.pricePerSlotWei) >= 1n << 256n
        : terms.pricePerSlotWei !== "" || terms.sponsored))
    throw new ControlError("incompatible");
  if (existing) {
    if (terms.scope !== "existing" || terms.tier || hex(terms.agent) !== existing.agent || hex(terms.release) !== existing.release ||
        terms.seconds !== existing.expires - existing.created || terms.seconds < 1 || terms.seconds > 366 * 86400 ||
        terms.memoryBytes === 0n || terms.memoryBytes > 4n << 30n || terms.memoryBytes % 65536n !== 0n)
      throw new ControlError("incompatible");
  } else if (terms.scope !== (paidSeconds ? "deploy" : "trial") || terms.tier !== "minimal" ||
      terms.seconds !== (paidSeconds ?? trialSeconds) || terms.agent.length || terms.release.length ||
      terms.memoryBytes !== 512n << 20n) throw new ControlError("incompatible");
  return terms;
}

export function decodePrepared(raw: Buffer, requestId: string): AgentDraftRecord {
  const reply = exact(raw, () => {
    const value = fromBinary(PreparedAgentSchema, raw, { readUnknownFields: false });
    return { value, bytes: toBinary(PreparedAgentSchema, value) };
  });
  const view = fleet(reply.agent);
  if (reply.requestId !== requestId || view.state !== "prepared" || !reply.releasePayload.length ||
      reply.releasePayload.length > 8192) throw new ControlError("incompatible");
  return { fleet: view, payload: Buffer.from(reply.releasePayload) };
}

export type AgentProofRecord = { activation: string; evidence: string };

export function decodeProof(raw: Buffer, requestId: string, agent: string, release: string): AgentProofRecord {
  const reply = exact(raw, () => {
    const value = fromBinary(AgentProofSchema, raw, { readUnknownFields: false });
    return { value, bytes: toBinary(AgentProofSchema, value) };
  });
  if (reply.requestId !== requestId || hex(reply.agent) !== agent || hex(reply.release) !== release ||
      reply.activation.length !== 32 || !reply.evidence.length || reply.evidence.length > 12288)
    throw new ControlError("incompatible");
  return { activation: hex(reply.activation), evidence: hex(reply.evidence) };
}
