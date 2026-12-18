import { z } from "zod";

// Equal-length canonical decimal strings compare lexicographically. No Number
// conversion occurs, even for an untrusted, oversized string.
function unsigned(maximum: string) {
  return z
    .string()
    .regex(/^(0|[1-9][0-9]{0,19})$/)
    .refine(
      (value) =>
        value.length < maximum.length || (value.length === maximum.length && value <= maximum),
    );
}

export const uint32Text = unsigned("4294967295");
export const uint64Text = unsigned("18446744073709551615");
