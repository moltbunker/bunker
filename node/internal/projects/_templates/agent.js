// Uppercase ASCII letters. Leave all other bytes intact.
export function handle(route, input, reply) {
  if (route.length === 0 || input.length > reply.length) return -1;
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    reply[i] = c >= 97 && c <= 122 ? c - 32 : c;
  }
  return input.length;
}
