// Trusted frontend run only inside the disposable ARM64 build VM. The
// guest's text is parsed, type-checked and emitted. It is never required
// or evaluated in the compiler process.
"use strict";
const fs = require("node:fs");
const ts = require("/ts/typescript.js");
const lower = require("/ts/lower.cjs");

function check(ok) {
  if (!ok) throw new Error("Unsupported TypeScript module");
}

const javascript = process.argv[2] === "--javascript";
function validate(file) {
  check(!file.parseDiagnostics.length && file.statements.length === 1 &&
    !file.referencedFiles.length && !file.libReferenceDirectives.length &&
    !file.typeReferenceDirectives.length && !file.checkJsDirective && !file.commentDirectives?.length);
  const fn = file.statements[0];
  check(ts.isFunctionDeclaration(fn) && fn.name?.text === "handle" &&
    fn.modifiers?.length === 1 && fn.modifiers[0].kind === ts.SyntaxKind.ExportKeyword &&
    fn.body && !fn.asteriskToken && !fn.typeParameters && fn.parameters.length === 3 &&
    (javascript ? !fn.type : fn.type?.kind === ts.SyntaxKind.NumberKeyword));
  for (const p of fn.parameters) {
    check(ts.isIdentifier(p.name) && !p.initializer && !p.dotDotDotToken && !p.questionToken &&
      !p.modifiers && (javascript ? !p.type : p.type && ts.isTypeReferenceNode(p.type) &&
      p.type.typeName.text === "Uint8Array" && !p.type.typeArguments));
  }
  let remaining = 12000;
  let returns = false;
  function walk(node, depth) {
    check(--remaining >= 0 && depth <= 80);
    // In particular reject type-level module lookups, assertions and
    // directives that could silence an otherwise invalid assignment.
    if (ts.isReturnStatement(node)) returns = true;
    if (ts.isTypeNode(node)) {
      check(!javascript);
      check(node.kind === ts.SyntaxKind.NumberKeyword || node.kind === ts.SyntaxKind.BooleanKeyword);
    }
    check(!ts.isDeclarationStatement(node) && !ts.isCallExpression(node) &&
      !ts.isFunctionExpression(node) && !ts.isArrowFunction(node) && !ts.isNewExpression(node));
    ts.forEachChild(node, child => walk(child, depth + 1));
  }
  walk(fn.body, 0);
  check(returns);
}

function compile() {
  check(ts.version === "6.0.3");
  const filename = javascript ? "/agent.js" : "/agent.ts";
  const source = fs.readFileSync(filename, "utf8");
  check(source && Buffer.byteLength(source) <= 65536 && !source.includes("\0"));
  const target = ts.ScriptTarget.ES2022;
  const file = ts.createSourceFile(filename, source, target, true, javascript ? ts.ScriptKind.JS : ts.ScriptKind.TS);
  validate(file);
  const api = fs.readFileSync("/ts/api.d.ts", "utf8");
  const files = new Map([
    [file.fileName, file],
    ["/api.d.ts", ts.createSourceFile("/api.d.ts", api, target, true, ts.ScriptKind.TS)],
  ]);
  let emitted;
  // No compiler filesystem host, module loader, plugin, tsconfig or
  // package discovery. These two source objects are the entire project.
  const host = {
    getSourceFile: path => files.get(path),
    getDefaultLibFileName: () => "/api.d.ts",
    getCurrentDirectory: () => "/",
    getCanonicalFileName: path => path,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => "\n",
    fileExists: path => files.has(path),
    readFile: path => files.get(path)?.text,
    writeFile(path, js) {
      check(path === "/agent.js" && !emitted && Buffer.byteLength(js) <= 131072);
      emitted = js;
    },
  };
  const options = {
    target, module: ts.ModuleKind.ES2022, moduleResolution: ts.ModuleResolutionKind.Bundler,
    rootDir: "/", types: [], noLib: true, noResolve: true, strict: true, noImplicitReturns: true,
    isolatedModules: true, noEmitOnError: true, removeComments: true, newLine: ts.NewLineKind.LineFeed,
  };
  // The same checked byte backend handles direct JS. Do not execute or
  // transpile it. checkJs catches invalid syntax, scopes and return paths.
  if (javascript) Object.assign(options, {
    allowJs: true, checkJs: true, noImplicitAny: false, noEmit: true,
  });
  const program = ts.createProgram([...files.keys()], options, host);
  check(!ts.getPreEmitDiagnostics(program).length);
  let js = file;
  if (!javascript) {
    const result = program.emit();
    check(!result.emitSkipped && !result.diagnostics.length && emitted);
    js = ts.createSourceFile("/agent.js", emitted, target, true, ts.ScriptKind.JS);
  }
  const code = lower(ts, js);
  check(Buffer.byteLength(code) <= 512 * 1024);
  fs.writeFileSync("result.c", code, { flag: "wx", mode: 0o600 });
}

try {
  compile();
} catch {
  // Compiler diagnostics can include input text. Only a fixed failure
  // reaches the VM supervisor.
  process.exitCode = 1;
}
