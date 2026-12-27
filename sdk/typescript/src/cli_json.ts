import type { z } from "zod";
import { BunkerError } from "./errors";

// Every supported CLI action emits one compact JSON line. Compare its
// normalized representation before validation to reject duplicate keys,
// lossy numeric conversions, extra output and malformed UTF-8.
export function decode<T>(bytes: Buffer, schema: z.ZodType<T>): T {
  const text = new TextDecoder("utf-8", {
    fatal: true,
    ignoreBOM: true,
  }).decode(bytes);
  const data: unknown = JSON.parse(text);
  const canonical = JSON.stringify(data).replace(
    /[<>&\u2028\u2029]/gu,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
  if (text !== `${canonical}\n`) throw new BunkerError("protocol");
  return schema.parse(data);
}
