"""Offline local-python-v1 compiler. Parse the public file without executing it.

Only the byte-handler subset below reaches Clang. Identifiers, comments and
other source text never become C tokens. Integer expression operands cannot
mutate state. Temporary values preserve Python's short-circuit semantics.
"""
import _ast as ast
import os

BUILTINS = {"range", "len", "enumerate"}
BINARY = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*"}
BITS = {ast.BitAnd: "&", ast.BitOr: "|", ast.BitXor: "^"}
CHECKED = {ast.FloorDiv: "floor_div", ast.Mod: "modulo",
           ast.LShift: "shift_left", ast.RShift: "shift_right"}
COMPARE = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.Gt: ">",
           ast.LtE: "<=", ast.GtE: ">="}
BUFFERS = (("route", "(int)route_len"), ("input", "(int)input_len"),
           ("reply", "(int)BUNKER_REPLY_MAX"))


def require(condition):
    if not condition:
        raise ValueError("Unsupported Python handler")


def nodes(node, depth=0):
    require(depth <= 64)
    yield node
    for field in node._fields:
        value = getattr(node, field)
        for child in value if isinstance(value, list) else (value,):
            if isinstance(child, ast.AST):
                yield from nodes(child, depth + 1)


def call(node, name):
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == name and not node.keywords)


def binary(left, op, right):
    if type(op) in BINARY:
        return f"integer((long long)({left}) {BINARY[type(op)]} ({right}))"
    if type(op) in BITS:
        return f"({left} {BITS[type(op)]} {right})"
    require(type(op) in CHECKED)
    return f"{CHECKED[type(op)]}({left}, {right})"


class Handler:
    def __init__(self, tree):
        self.body = []
        self.temporaries = 0
        self.variables = {}
        require(len(tree.body) == 1 and isinstance(tree.body[0], ast.FunctionDef))
        fn = tree.body[0]
        args = fn.args
        require(fn.name == "handle" and not fn.decorator_list and not fn.type_params
                and not args.posonlyargs and not args.vararg and not args.kwarg
                and not args.kwonlyargs and not args.defaults and len(args.args) == 3)
        self.buffers = dict(zip((p.arg for p in args.args), BUFFERS))
        require(len(self.buffers) == 3 and not BUILTINS.intersection(self.buffers))
        for annotation, expected in zip([p.annotation for p in args.args] + [fn.returns],
                                        ("bytes", "bytes", "bytearray", "int")):
            require(annotation is None or
                    (isinstance(annotation, ast.Name) and annotation.id == expected))

        for count, node in enumerate(nodes(tree), 1):
            require(count <= 8192)
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                require(node.id not in self.buffers and node.id not in BUILTINS)
                self.variables.setdefault(node.id, "v" + str(len(self.variables)))
                require(len(self.variables) <= 256)
        require(self.block(fn.body))

    def temporary(self):
        self.temporaries += 1
        return "t" + str(self.temporaries)

    def buffer(self, node):
        require(isinstance(node, ast.Name) and node.id in self.buffers)
        return self.buffers[node.id]

    def index(self, node, writing=False):
        name, length = self.buffer(node.value)
        require(not writing or name == "reply")
        return f"{name}[index_of({self.expr(node.slice)}, {length})]"

    def expr(self, node):
        if isinstance(node, ast.Name):
            v = self.variables[node.id]
            return f"local({v}, {v}_bound)"
        if isinstance(node, ast.Constant):
            require(type(node.value) in (int, bool) and 0 <= node.value <= 2147483647)
            return str(int(node.value))
        if isinstance(node, ast.Subscript):
            return self.index(node)
        if call(node, "len") and len(node.args) == 1:
            return self.buffer(node.args[0])[1]
        if isinstance(node, ast.BinOp):
            return binary(self.expr(node.left), node.op, self.expr(node.right))
        if isinstance(node, ast.UnaryOp):
            if isinstance(node.op, ast.USub):
                if (isinstance(node.operand, ast.Constant) and type(node.operand.value) is int
                        and node.operand.value == 2147483648):
                    return "(-2147483647 - 1)"
                return binary("0", ast.Sub(), self.expr(node.operand))
            op = {ast.Not: "!", ast.Invert: "~", ast.UAdd: "+"}[type(node.op)]
            return f"({op}({self.expr(node.operand)}))"
        if isinstance(node, ast.IfExp):
            return f"({self.expr(node.test)} ? {self.expr(node.body)} : {self.expr(node.orelse)})"
        if isinstance(node, ast.BoolOp):
            require(len(node.values) <= 32)
            result = self.expr(node.values[-1])
            for value in reversed(node.values[:-1]):
                temp = self.temporary()
                yes, no = (result, temp) if isinstance(node.op, ast.And) else (temp, result)
                result = f"(({temp} = {self.expr(value)}) ? {yes} : {no})"
            return result
        if isinstance(node, ast.Compare):
            left = self.expr(node.left)
            parts = []
            for i, (op, other) in enumerate(zip(node.ops, node.comparators)):
                right = self.expr(other)
                if i + 1 < len(node.ops):
                    temp = self.temporary()
                    right = f"({temp} = {right})"
                parts.append(f"({left} {COMPARE[type(op)]} {right})")
                if i + 1 < len(node.ops):
                    left = temp
            return "(" + " && ".join(parts) + ")"
        raise ValueError("Unsupported expression")

    def assign(self, target, rhs):
        if isinstance(target, ast.Name):
            v = self.variables[target.id]
            self.body.append(f"{v} = {rhs}; {v}_bound = 1;")
        else:
            require(isinstance(target, ast.Subscript))
            self.body.append(f"{self.index(target, writing=True)} = as_byte({rhs});")

    def loop(self, node):
        require(not node.orelse)
        seq = node.iter
        counter = "i" + str(len(self.body))
        if call(seq, "range"):
            require(isinstance(node.target, ast.Name) and 1 <= len(seq.args) <= 3)
            args = [self.expr(arg) for arg in seq.args]
            start, end = ("0", args[0]) if len(args) == 1 else args[:2]
            step = args[2] if len(args) == 3 else "1"
            # Capture range arguments once. One final increment may step
            # beyond int32 even when every value of the range fits.
            self.body.extend(("{", f"long long {counter} = {start};",
                              f"int end = {end};", f"int step = {step};",
                              "if (!step) __builtin_trap();",
                              f"for (; step > 0 ? {counter} < end : {counter} > end; {counter} += step) {{"))
            self.assign(node.target, f"(int){counter}")
            self.block(node.body)
            self.body.append("}}")
            return

        index, item = None, node.target
        if call(seq, "enumerate"):
            require(len(seq.args) == 1 and isinstance(item, ast.Tuple) and len(item.elts) == 2)
            index, item = item.elts
            require(isinstance(index, ast.Name))
            seq = seq.args[0]
        require(isinstance(item, ast.Name))
        name, length = self.buffer(seq)
        self.body.append(f"for (int {counter} = 0; {counter} < {length}; ++{counter}) {{")
        if index:
            self.assign(index, counter)
        self.assign(item, f"{name}[{counter}]")
        self.block(node.body)
        self.body.append("}")

    def block(self, statements):
        returns = False
        for node in statements:
            if isinstance(node, ast.Return):
                self.body.append(f"return {self.expr(node.value)};")
                returns = True
            elif isinstance(node, ast.Assign):
                require(len(node.targets) == 1)
                self.assign(node.targets[0], self.expr(node.value))
            elif isinstance(node, ast.AugAssign):
                # Augmented indexing needs a single evaluation of the index.
                if isinstance(node.target, ast.Subscript):
                    address = self.index(node.target, writing=True)
                    rhs = binary("*p", node.op, self.expr(node.value))
                    self.body.append(f"{{ byte *p = &{address}; *p = as_byte({rhs}); }}")
                else:
                    require(isinstance(node.target, ast.Name))
                    self.assign(node.target, binary(self.expr(node.target), node.op, self.expr(node.value)))
            elif isinstance(node, ast.If):
                self.body.append(f"if ({self.expr(node.test)}) {{")
                yes = self.block(node.body)
                self.body.append("} else {")
                no = self.block(node.orelse)
                self.body.append("}")
                returns = returns or (yes and no)
            elif isinstance(node, ast.For):
                self.loop(node)
            elif isinstance(node, ast.While) and not node.orelse:
                self.body.append(f"while ({self.expr(node.test)}) {{")
                self.block(node.body)
                self.body.append("}")
            elif isinstance(node, ast.Break):
                self.body.append("break;")
            elif isinstance(node, ast.Continue):
                self.body.append("continue;")
            elif not isinstance(node, ast.Pass):
                raise ValueError("Unsupported statement")
        return returns

    def emit(self):
        lines = ['#include "py/runtime.h"',
                 "int handle(const byte *route, size32 route_len, const byte *input,",
                 "           size32 input_len, byte reply[BUNKER_REPLY_MAX]) {"]
        for name in self.variables.values():
            lines.append(f"int {name} = 0, {name}_bound = 0;")
        lines.extend(f"int t{i};" for i in range(1, self.temporaries + 1))
        return "\n".join(lines + self.body + ["}", ""]).encode("ascii")


def main():
    with open("/agent.py", "rb") as source:
        text = source.read(65537).decode("utf-8")
    require(text and len(text.encode("utf-8")) <= 65536 and "\0" not in text)
    tree = compile(text, "/agent.py", "exec", flags=ast.PyCF_ONLY_AST, dont_inherit=True)
    handler = Handler(tree)
    # Validate symbol scopes and control flow with CPython's compiler.
    # No evaluation, loaders, code-object calls or guest-provided imports.
    compile(tree, "/agent.py", "exec", dont_inherit=True)
    result = handler.emit()
    require(len(result) <= 512 << 10)
    os.umask(0o077)
    with open("result.c", "xb") as output:
        output.write(result)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit(1) from None
