import { fromBinary, toBinary } from "@bufbuild/protobuf";
import type { LocalPaperResult, LocalPaperRoute } from "../bridge";
import { Control, InvokeResponseSchema } from "../generated/bunker/control/v1/control_pb";
import { ControlError } from "./endpoint";

export const localPaperMethod = `/${Control.typeName}/${Control.method.queryLocalPaper.name}`;
export class PaperMissing extends ControlError {
  constructor() {
    super("unavailable");
  }
}
export const maxPaperReply = 65536 + 34 + 11 + 34 + 4;
const component = "9f7651f28bb3e00ba5853c558673c6e534d615560690e1c47d557c60fb9523eb";

export function decodeLocalPaper(
  bytes: Buffer, route: LocalPaperRoute, profile: string, generation: bigint, requestId: string,
): LocalPaperResult {
  try {
    if (!bytes.length || bytes.length > maxPaperReply) throw new Error();
    const result = fromBinary(InvokeResponseSchema, bytes, { readUnknownFields: false });
    if (result.generation !== generation || result.requestId !== requestId ||
      Buffer.from(result.componentSha256).toString("hex") !== component ||
      !result.reply || result.reply.length > 65536 ||
      !bytes.equals(toBinary(InvokeResponseSchema, result))) throw new Error();

    const reply = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(result.reply);
    if (route === "search") {
      if (reply.length > 4999) throw new Error();
      const ids = reply === "" ? [] : reply.split("\n");
      if (ids.some((id, i) => !/^p[0-9]{3}$/.test(id) || id <= (ids[i - 1] ?? ""))) throw new Error();
    } else if (!reply || /[\uFFFD\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(reply)) {
      throw new Error();
    }
    return { ok: true, reply, route, profile, generation: String(generation) };
  } catch {
    throw new ControlError("incompatible");
  }
}
