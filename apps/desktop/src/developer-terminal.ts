import { Terminal } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";

// Only the printable alphabet produced by sanitizeOutput may reach xterm.
// There is no process, PTY, input channel, link provider or terminal add-on.
export function display(host: HTMLElement, text: string) {
  if (text.length > 256 * 161 || /[^\x20-\x7e\n]/u.test(text)) throw new Error("Invalid output");
  const size = () => ({
    cols: Math.max(32, Math.min(160, Math.floor((host.clientWidth - 24) / 8))),
    rows: Math.max(4, Math.floor((host.clientHeight - 8) / 19)),
  });
  const token = getComputedStyle(host);
  const term = new Terminal({
    ...size(),
    disableStdin: true,
    allowProposedApi: false,
    linkHandler: null,
    scrollback: 1280,
    convertEol: true,
    cursorBlink: false,
    cursorInactiveStyle: "none",
    fontSize: 13,
    fontFamily: "Menlo, monospace",
    lineHeight: 1.4,
    theme: {
      background: token.getPropertyValue("--well"),
      foreground: token.getPropertyValue("--ink"),
      cursor: token.getPropertyValue("--well"),
      selectionBackground: token.getPropertyValue("--move"),
    },
  });
  const observer = new ResizeObserver(() => {
    const { cols, rows } = size();
    if (term.cols !== cols || term.rows !== rows) term.resize(cols, rows);
  });
  const dispose = () => {
    observer.disconnect();
    term.dispose();
  };
  try {
    term.attachCustomKeyEventHandler(() => false);
    term.open(host);
    term.write(text, () => term.scrollToTop());
    observer.observe(host);
    // Provide the whole filtered transcript even when the canvas scrolls.
    const transcript = document.createElement("pre");
    transcript.className = "developer-transcript";
    transcript.textContent = text;
    host.appendChild(transcript);
    return dispose;
  } catch (error) {
    dispose();
    throw error;
  }
}
