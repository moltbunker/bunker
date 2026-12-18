import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  ProviderControlReplySchema,
  ProviderControlRequestSchema,
} from "../generated/bunker/control/v1/control_pb";
import { type Change, validChange } from "../provider-limits";
import { sign, withSession } from "./client";
import { ControlError } from "./endpoint";
import { unary } from "./grpc";
import { maxProviderReply, providerControlMethod } from "./provider";

type Action = "check" | "read" | "save";

export function decodeProviderControl(
  raw: Buffer,
  profile: string,
  generation: bigint,
  requestId: string,
  action: Action,
) {
  try {
    if (!raw.length || raw.length > maxProviderReply) throw new ControlError("incompatible");
    const reply = fromBinary(ProviderControlReplySchema, raw, {
      readUnknownFields: false,
    });
    if (
      !raw.equals(toBinary(ProviderControlReplySchema, reply)) ||
      reply.profile !== profile ||
      !generation ||
      reply.generation !== generation ||
      reply.requestId !== requestId ||
      reply.action !== action
    )
      throw new ControlError("incompatible");
    return reply;
  } catch {
    throw new ControlError("incompatible");
  }
}

// One fresh authenticated call. Never retry a save after a lost reply.
export function providerCall(path: string, signal: AbortSignal, action: Action, change?: Change) {
  if (
    (action !== "check" && action !== "read" && action !== "save") ||
    (action === "save" ? !change || !validChange(change) : change !== undefined)
  )
    throw new ControlError("denied");
  const timeout = action === "check" ? 15_000 : 5_000;
  const preset = change?.preset ?? "";
  const revision = change?.revision ?? "";
  return withSession(path, signal, timeout + 2000, async (session, target) => {
    let generation = 0n;
    const signed = await sign(
      session,
      target,
      action === "read" ? "desktop" : "lifecycle",
      providerControlMethod,
      (header) =>
        toBinary(
          ProviderControlRequestSchema,
          create(ProviderControlRequestSchema, {
            header,
            generation,
            action,
            preset,
            revision,
          }),
        ),
      (boot) => {
        generation = boot;
      },
    );
    return decodeProviderControl(
      await unary(session, signed.path, signed.request, timeout),
      target.profile,
      signed.generation,
      signed.requestId,
      action,
    );
  });
}
