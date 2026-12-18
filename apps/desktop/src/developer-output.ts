const inputLimit = 64 * 1024;
const lineLimit = 256;
const columns = 160;

// Consume one ESC or C1 function, including the payload of terminal strings.
// An unterminated string hides the remaining bytes instead of printing its
// clipboard, link or other payload. Each character is visited at most twice.
function afterControl(text: string, start: number): number {
  let i = start;
  let code = text.charCodeAt(i++);
  if (code === 0x1b) {
    const next = text.charCodeAt(i);
    if (next >= 0x40 && next <= 0x5f) {
      code = next + 0x40; // Seven-bit spelling of a C1 function.
      i++;
    } else {
      while (text.charCodeAt(i) >= 0x20 && text.charCodeAt(i) <= 0x2f) i++;
      const final = text.charCodeAt(i);
      return final >= 0x30 && final <= 0x7e ? i + 1 : i;
    }
  }
  if (code === 0x9b) {
    // CSI parameters and intermediates, then one final byte.
    while (text.charCodeAt(i) >= 0x20 && text.charCodeAt(i) <= 0x3f) i++;
    const final = text.charCodeAt(i);
    return final >= 0x40 && final <= 0x7e ? i + 1 : i;
  }
  // DCS, SOS, OSC, PM and APC.
  if (code === 0x90 || code === 0x98 || code >= 0x9d) {
    while (i < text.length) {
      const byte = text.charCodeAt(i++);
      if (byte === 0x9c || (code === 0x9d && byte === 7)) break;
      if (byte === 0x1b && text[i] === "\\") return i + 1;
    }
  }
  return i;
}

// Only printable ASCII and LF may reach xterm. Showing other code points
// explicitly keeps column counts exact and makes invisible characters visible.
export function sanitizeOutput(input: string): string {
  const { read } = new TextEncoder().encodeInto(
    input.slice(0, inputLimit),
    new Uint8Array(inputLimit),
  );
  const text = input.slice(0, read);
  let clipped = read < input.length;
  const lines: string[] = [];
  let line = "";
  let overflow = false;
  for (let i = 0; i < text.length; ) {
    const code = text.codePointAt(i) ?? 0;
    if (code === 0x1b || (code >= 0x80 && code <= 0x9f)) {
      i = afterControl(text, i);
      continue;
    }
    i += code > 0xffff ? 2 : 1;
    if (code === 10) {
      lines.push(line);
      if (lines.length === lineLimit) {
        clipped = true;
        break;
      }
      line = "";
      overflow = false;
      continue;
    }
    if (overflow || (code === 13 && text[i] === "\n")) continue;
    let token: string;
    if (code === 9) token = " ".repeat(4 - (line.length % 4));
    else if (code >= 0x20 && code <= 0x7e) token = String.fromCharCode(code);
    else token = `<U+${code.toString(16).toUpperCase().padStart(4, "0")}>`;
    if (line.length + token.length > columns) {
      line = `${line.slice(0, columns - 3)}...`;
      overflow = true;
      clipped = true;
    } else {
      line += token;
    }
  }
  lines.push(line);
  if (clipped) {
    lines.length = Math.min(lines.length, lineLimit - 1);
    lines.push("[Output clipped]");
  }
  return lines.join("\n");
}
