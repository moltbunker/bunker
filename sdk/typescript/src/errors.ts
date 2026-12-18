export type ErrorKind =
  | "invalid"
  | "cancelled"
  | "timeout"
  | "unavailable"
  | "denied"
  | "protocol"
  | "conflict"
  | "unauthenticated"
  | "missing"
  | "limited";

export interface RequestOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

// Keep untrusted diagnostics, credentials and response bodies out of errors.
// For an interrupted write, use the operation ID to reconcile the outcome.
export class BunkerError extends Error {
  override readonly name = "BunkerError";
  constructor(
    public readonly kind: ErrorKind,
    public readonly status?: number,
    public readonly operationId?: string,
  ) {
    super(`Bunker request failed (${kind})`);
  }
}
