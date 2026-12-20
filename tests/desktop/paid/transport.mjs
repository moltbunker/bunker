// Integration transport only. A Linux test client authenticates the actual
// calls over its private socket. No daemon credential is exported to the Mac.
import { create, fromBinary } from "@bufbuild/protobuf";
import { randomBytes } from "node:crypto";
import { createInterface } from "node:readline";
import { HeaderSchema, LocalPaymentReplySchema } from "../../../apps/desktop/src/generated/bunker/control/v1/control_pb";

let link, environment, order, release;
let queue = Promise.resolve();
export function exchange(message) {
  queue = queue.then(async () => {
    link ??= createInterface({ input: process.stdin, terminal: false })[Symbol.asyncIterator]();
    process.stdout.write(`BUNKER ${JSON.stringify(message)}\n`);
    const line = await link.next();
    if (line.done || line.value.length > 524288) throw Error("test transport closed");
    return JSON.parse(line.value);
  });
  return queue;
}
export async function connect() {
  environment = await exchange({ kind: "init" });
  return environment;
}
export function trace(label) {
  process.stderr.write(`DESKTOP ${label}\n`);
}
export function withSession(profile, signal, _timeout, call) {
  if (profile !== "/lab/owner" || signal.aborted) throw Error();
  return call({ signal }, { profile: environment.profile });
}
export async function sign(session, target, role, path, encode, check) {
  const requestId = randomBytes(16).toString("hex");
  const generation = BigInt(environment.generation);
  check?.(generation);
  session.role = role;
  return { path, generation, requestId, request: encode(create(HeaderSchema, { major: 1, profile: target.profile, requestId })) };
}
export async function unary(session, path, request) {
  session.signal.throwIfAborted();
  const method = path.split("/").pop();
  const reply = await exchange({ kind: "rpc", method, role: session.role, data: Buffer.from(request).toString("base64") });
  if (reply.error) {
    trace(`${method} refused`);
    throw Error();
  }
  const bytes = Buffer.from(reply.data, "base64");
  if (method === "LocalPayment") {
    const payment = fromBinary(LocalPaymentReplySchema, bytes);
    const action = payment.action;
    if (["fund", "refund", "extend"].includes(action)) {
      order = `0x${payment.agent}`;
      release = `0x${payment.release}`;
      await exchange({ kind: "stage", action, order, release });
    }
  } else if (method === "ApproveAgentActivation") {
    await exchange({ kind: "stage", action: "activate", order, release });
  }
  return bytes;
}
