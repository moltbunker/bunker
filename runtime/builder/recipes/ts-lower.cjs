// Restricted ECMAScript backend. Read only the AST emitted by the pinned
// TypeScript compiler. User identifiers, source snippets and strings are
// never copied into C. Expressions are pure, and every access is checked.
"use strict";
module.exports = function lower(ts, js) {
  function check(ok) {
    if (!ok) throw new Error("Unsupported byte operation");
  }
  check(!js.parseDiagnostics.length && js.statements.length === 1);
  const fn = js.statements[0];
  check(ts.isFunctionDeclaration(fn) && fn.name?.text === "handle" &&
    fn.body && fn.parameters.length === 3);
  const buffers = [
    { code: "route", len: "route_len" },
    { code: "input", len: "input_len" },
    { code: "reply", len: "BUNKER_REPLY_MAX" },
  ];
  const arrays = new Map(fn.parameters.map((p, i) => [p.name.text, buffers[i]]));
  check(arrays.size === 3);
  let count = 0;
  let vars = new Map();

  function inScope(body) {
    const outer = vars;
    vars = new Map(outer);
    const code = body();
    vars = outer;
    return code;
  }

  function variable(node) {
    check(ts.isIdentifier(node) && vars.has(node.text));
    return vars.get(node.text);
  }

  function array(node) {
    check(!node.questionDotToken && ts.isIdentifier(node.expression));
    const a = arrays.get(node.expression.text);
    check(a);
    return a;
  }

  function element(node) {
    const a = array(node);
    const i = typed(node.argumentExpression, "number");
    return `${a.code}[index_of(${i}, ${a.len})]`;
  }

  function typed(node, type) {
    const value = expr(node);
    check(value.type === type);
    return value.code;
  }

  const number = code => ({ type: "number", code });
  const bool = code => ({ type: "boolean", code });

  function expr(node) {
    if (ts.isParenthesizedExpression(node)) return expr(node.expression);
    if (ts.isIdentifier(node)) return variable(node);
    if (ts.isNumericLiteral(node)) {
      const n = Number(node.text);
      check(Number.isSafeInteger(n) && n >= 0);
      return number(`${n}.0`);
    }
    if (node.kind === ts.SyntaxKind.TrueKeyword) return bool("1");
    if (node.kind === ts.SyntaxKind.FalseKeyword) return bool("0");
    if (ts.isElementAccessExpression(node)) return number(`((double)${element(node)})`);
    if (ts.isPropertyAccessExpression(node) && node.name.text === "length")
      return number(`((double)${array(node).len})`);
    if (ts.isPrefixUnaryExpression(node)) {
      const op = ts.tokenToString(node.operator);
      if (op === "!") return bool(`(!${typed(node.operand, "boolean")})`);
      const x = typed(node.operand, "number");
      if (op === "~") return number(`((double)(int)~bits(${x}))`);
      check(op === "+" || op === "-");
      return number(`(${op}${x})`);
    }
    if (ts.isConditionalExpression(node)) {
      const condition = typed(node.condition, "boolean");
      const yes = expr(node.whenTrue);
      const no = typed(node.whenFalse, yes.type);
      return { type: yes.type, code: `(${condition}?${yes.code}:${no})` };
    }
    check(ts.isBinaryExpression(node));
    const op = ts.tokenToString(node.operatorToken.kind);
    const { type, code: x } = expr(node.left);
    const y = typed(node.right, type);
    if (op === "===" || op === "!==") return bool(`(${x}${op.slice(0, 2)}${y})`);
    if (op === "&&" || op === "||") {
      check(type === "boolean");
      return bool(`(${x}${op}${y})`);
    }
    check(type === "number");
    if (["<", ">", "<=", ">="].includes(op)) return bool(`(${x}${op}${y})`);
    if (["+", "-", "*", "/"].includes(op)) return number(`(${x}${op}${y})`);
    if (op === "%") return number(`remainder(${x}, ${y})`);
    if (["&", "|", "^"].includes(op))
      return number(`((double)(int)(bits(${x})${op}bits(${y})))`);
    if (op === "<<") return number(`((double)(int)(bits(${x})<<(bits(${y})&31)))`);
    if (op === ">>") return number(`((double)((int)bits(${x})>>(bits(${y})&31)))`);
    check(op === ">>>");
    return number(`((double)(bits(${x})>>(bits(${y})&31)))`);
  }

  function declare(list) {
    check(ts.isVariableDeclarationList(list) && list.declarations.length === 1 &&
      list.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const));
    const { name, initializer } = list.declarations[0];
    check(ts.isIdentifier(name) && initializer && !arrays.has(name.text) && !vars.has(name.text));
    const value = expr(initializer);
    const code = `v${++count}`;
    vars.set(name.text, { type: value.type, code, mutable: !!(list.flags & ts.NodeFlags.Let) });
    return `${value.type === "number" ? "double" : "int"} ${code} = ${value.code}`;
  }

  function assign(node) {
    if (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) {
      const v = variable(node.operand);
      const op = ts.tokenToString(node.operator);
      check(v.mutable && v.type === "number" && (op === "++" || op === "--"));
      return v.code + op;
    }
    check(ts.isBinaryExpression(node));
    const op = ts.tokenToString(node.operatorToken.kind);
    if (ts.isElementAccessExpression(node.left)) {
      check(op === "=" && array(node.left).code === "reply");
      return `${element(node.left)} = (byte)bits(${typed(node.right, "number")})`;
    }
    const v = variable(node.left);
    check(v.mutable && (op === "=" || (v.type === "number" && ["+=", "-=", "*=", "/="].includes(op))));
    return `${v.code} ${op} ${typed(node.right, v.type)}`;
  }

  function block(node) {
    return inScope(() => {
      const body = ts.isBlock(node) ? node.statements : [node];
      return "{\n" + body.map(statement).join("\n") + "\n}";
    });
  }

  function statement(node) {
    if (ts.isBlock(node)) return block(node);
    if (ts.isVariableStatement(node)) return declare(node.declarationList) + ";";
    if (ts.isExpressionStatement(node)) return assign(node.expression) + ";";
    if (ts.isReturnStatement(node) && node.expression)
      return `return reply_len(${typed(node.expression, "number")});`;
    if (ts.isIfStatement(node)) {
      const code = `if (${typed(node.expression, "boolean")}) ${block(node.thenStatement)}`;
      return node.elseStatement ? code + " else " + block(node.elseStatement) : code;
    }
    if (ts.isForStatement(node) && node.initializer && node.condition && node.incrementor) {
      return inScope(() => {
        const start = declare(node.initializer);
        const test = typed(node.condition, "boolean");
        return `for (${start}; ${test}; ${assign(node.incrementor)}) ${block(node.statement)}`;
      });
    }
    if (ts.isWhileStatement(node))
      return `while (${typed(node.expression, "boolean")}) ${block(node.statement)}`;
    if (ts.isBreakStatement(node) && !node.label) return "break;";
    if (ts.isContinueStatement(node) && !node.label) return "continue;";
    throw new Error("Unsupported byte statement");
  }

  return '#include "ts/runtime.h"\n' +
    "int handle(const byte *route, size32 route_len, const byte *input, size32 input_len, " +
    "byte reply[BUNKER_REPLY_MAX]) " + block(fn.body) + "\n";
};
