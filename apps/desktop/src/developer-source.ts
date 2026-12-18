import { editor, languages } from "monaco-editor/esm/vs/editor/editor.api.js";
import { language as rust } from "monaco-editor/esm/vs/basic-languages/rust/rust.js";
import { language as typescript } from "monaco-editor/esm/vs/basic-languages/typescript/typescript.js";
import { language as yaml } from "monaco-editor/esm/vs/basic-languages/yaml/yaml.js";

const wit: languages.IMonarchLanguage = {
  tokenizer: {
    root: [
      [/\/\/.*/, "comment"],
      [
        /\b(?:package|world|interface|record|resource|flags|variant|enum|use|import|export|type|func)\b/,
        "keyword",
      ],
      [/\b(?:string|bool|u8|u16|u32|u64|list|option|result)\b/, "type"],
    ],
  },
};
for (const [id, syntax] of Object.entries({ rust, typescript, yaml, wit })) {
  languages.register({ id });
  languages.setMonarchTokensProvider(id, syntax);
}

// Monaco's interactive editor emits inline layout HTML. This read-only view
// uses its standalone tokenizer and builds only text nodes and fixed classes.
// Long lines and large files remain readable without expensive highlighting.
export function display(host: HTMLElement, text: string, extension: string) {
  const language = extension === "rs" ? "rust" : extension === "ts" ? "typescript" : extension;
  const source = text
    .replaceAll("\r\n", "\n")
    .replace(/[\p{Cf}\p{Cc}]/gu, (c) =>
      c === "\n" || c === "\t"
        ? c
        : `<U+${c.codePointAt(0)?.toString(16).toUpperCase().padStart(4, "0")}>`,
    );
  const code = document.createElement("pre");
  code.className = "developer-source";
  code.tabIndex = 0;
  code.setAttribute("aria-label", "Read-only source");
  const lines = source.split("\n");
  if (source.length > 32768 || lines.length > 1024 || lines.some((line) => line.length > 512)) {
    code.textContent = source;
  } else {
    const tokens = editor.tokenize(source, language);
    for (const [i, line] of lines.entries()) {
      const row = document.createElement("span");
      row.className = "source-line";
      const parts = tokens[i] ?? [];
      if (parts.length === 0) row.textContent = line;
      for (const [k, token] of parts.entries()) {
        const part = document.createElement("span");
        const match = /^(comment|keyword|string|number|type|delimiter)\b/.exec(token.type);
        if (match) part.className = `syntax-${match[1]}`;
        part.textContent = line.slice(token.offset, parts[k + 1]?.offset);
        row.appendChild(part);
      }
      if (i < lines.length - 1) row.append("\n");
      code.appendChild(row);
    }
  }
  host.appendChild(code);
  return () => code.remove();
}
