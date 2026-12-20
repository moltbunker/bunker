// The disposable packaged window supplies both pipes. No external port.
import { setTimeout as sleep } from "node:timers/promises";

export const wait = (task, ms) => Promise.race([
  task,
  sleep(ms, null, { ref: false }).then(() => { throw new Error("Window timeout"); }),
]);

export function pipe(child, diagnostics) {
  const request = child.stdio[3], replies = child.stdio[4];
  const pending = new Map();
  let buffer = "", id = 0, closed = false;
  function close() {
    closed = true;
    for (const entry of pending.values()) entry.reject(new Error("Window closed"));
    pending.clear();
  }
  child.once("exit", close);
  request.on("error", close);
  replies.on("error", close).once("end", close);
  replies.setEncoding("utf8").on("data", chunk => {
    buffer += chunk;
    while (!closed) {
      const end = buffer.indexOf("\0");
      if (end === -1) return;
      let message;
      try {
        message = JSON.parse(buffer.slice(0, end));
      } catch {
        close();
        return;
      }
      buffer = buffer.slice(end + 1);
      if (message.method === "Runtime.exceptionThrown") diagnostics.push("renderer exception");
      const entry = pending.get(message.id);
      if (!entry) continue;
      pending.delete(message.id);
      if (message.error) entry.reject(new Error("Window command refused"));
      else entry.resolve(message.result);
    }
  });
  return async (method, params = {}, sessionId) => {
    if (closed) throw new Error("Window closed");
    const number = ++id;
    const task = new Promise((resolve, reject) => {
      pending.set(number, { resolve, reject });
      request.write(JSON.stringify({ id: number, method, params, sessionId }) + "\0");
    });
    try { return await wait(task, 8000); }
    finally { pending.delete(number); }
  };
}
