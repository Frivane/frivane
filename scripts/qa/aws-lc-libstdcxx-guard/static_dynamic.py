"""Function-local statics that need a C++ initialization guard.

Block-scope statics emit __cxa_guard_acquire / __cxa_guard_release when the
initializer is not a constant, and when the object is a class template
(its constructor runs). Calls in every initializer syntax are dynamic. File-scope statics and constant initializers are not
this class: the ssl library already uses both without libstdc++.

`text` is comment- and string-stripped. Line breaks are unchanged.
"""

import re

from source_context import constant_context, expand_macros

CALL_IN_INIT = re.compile(
    r"\b(?!sizeof\b|alignof\b|offsetof\b)[A-Za-z_][A-Za-z0-9_]*\s*\("
)
CONTROL = {"if", "for", "while", "switch", "catch"}
BLOCK_WORD = {"else", "do", "try"}
QUALIFIER = {
    "const", "volatile", "noexcept", "override", "final", "mutable",
    "constexpr",
}
SPECIFIER = QUALIFIER | {
    "unsigned", "signed", "long", "short", "static", "inline", "extern",
    "friend", "virtual", "explicit", "register", "typename", "auto",
    "struct", "class", "enum", "union", "thread_local",
}
TRIVIAL = {
    "bool", "char", "wchar_t", "char8_t", "char16_t", "char32_t", "short",
    "int", "long", "signed", "unsigned", "float", "double", "void",
    "size_t", "ptrdiff_t", "ssize_t", "time_t", "intptr_t", "uintptr_t",
    "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t",
    "int64_t", "uint64_t", "intmax_t", "uintmax_t",
}
OPS = (
    "->*", "::", ">>", "<<", "&&", "||", "==", "!=", "<=", ">=", "->",
    "++", "--",
)
BINARIES = (
    ("||",),
    ("&&",),
    ("|",),
    ("^",),
    ("&",),
    ("==", "!="),
    ("<", ">", "<=", ">="),
    ("<<", ">>"),
    ("+", "-"),
    ("*", "/", "%"),
)


def line_number(text, offset):
    return text.count("\n", 0, offset) + 1


def snippet(text, start, end):
    return " ".join(text[start:end].split())[:160]


def ident_char(char):
    return char.isalnum() or char == "_"


def is_word(text, index, word):
    end = index + len(word)
    if not text.startswith(word, index):
        return False
    before = text[index - 1] if index else " "
    after = text[end] if end < len(text) else " "
    return not ident_char(before) and not ident_char(after)


def skip_ws_left(text, index):
    while index >= 0 and text[index] in " \t\r\n":
        index -= 1
    return index


def word_ending_at(text, index):
    start = index
    while start > 0 and ident_char(text[start - 1]):
        start -= 1
    return text[start:index + 1], start


def word_before(text, index):
    index = skip_ws_left(text, index - 1)
    if index < 0 or not ident_char(text[index]):
        return "", index
    return word_ending_at(text, index)


def match_paren_left(text, close_at):
    depth = 0
    index = close_at
    while index >= 0:
        if text[index] == ")":
            depth += 1
        elif text[index] == "(":
            depth -= 1
            if depth == 0:
                return index
        index -= 1
    return -1


def skip_attribute_left(text, index):
    """`index` points at the closing ']' of an attribute."""
    depth = 0
    while index >= 0:
        if text[index] == "]":
            depth += 1
        elif text[index] == "[":
            depth -= 1
            if depth == 0:
                return index - 1
        index -= 1
    return -1


def skip_trailing(text, index):
    """Move left from the character before '{' past cv-qualifiers and -> type."""
    while index >= 0:
        index = skip_ws_left(text, index)
        if index < 0:
            return index
        if text[index] == "]":
            index = skip_attribute_left(text, index)
            continue
        if text[index] == ">" and index >= 1 and text[index - 1] == "-":
            index -= 2
            continue
        if text[index] == "&":
            index -= 1
            if index >= 0 and text[index] == "&":
                index -= 1
            continue
        if ident_char(text[index]):
            word, start = word_ending_at(text, index)
            if word in QUALIFIER:
                index = start - 1
                continue
            return index
        return index
    return index


def lookback_kind(text, index):
    paren = angle = bracket = 0
    while index >= 0:
        char = text[index]
        if char == ")":
            paren += 1
        elif char == "(":
            if paren == 0:
                break
            paren -= 1
        elif char == ">":
            angle += 1
        elif char == "<" and angle:
            angle -= 1
        elif char == "]":
            bracket += 1
        elif char == "[" and bracket:
            bracket -= 1
        elif char in ";{}" and paren == 0 and angle == 0 and bracket == 0:
            break
        elif ident_char(char) and paren == 0 and angle == 0 and bracket == 0:
            word, start = word_ending_at(text, index)
            if word in {"class", "struct", "union", "enum"}:
                return "class"
            if word in {"namespace", "extern"}:
                return "namespace"
            index = start - 1
            continue
        index -= 1
    return "block"


def brace_kind(text, brace_at):
    index = skip_trailing(text, brace_at - 1)
    if index < 0:
        return "block"
    char = text[index]
    if char in "={,":
        return "init"
    if char == "]":
        return "function"
    if char == ")":
        opened = match_paren_left(text, index)
        word, start = word_before(text, opened)
        if word == "constexpr":
            word, _start = word_before(text, start)
        if word in CONTROL:
            return "block"
        return "function"
    if ident_char(char):
        word, _start = word_ending_at(text, index)
        if word in BLOCK_WORD:
            return "block"
        if word in {"namespace", "extern"}:
            return "namespace"
    return lookback_kind(text, index)


def walk_scopes(text):
    """Return (function-local static offsets, final stack depth)."""
    stack = ["file"]
    found = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "{":
            stack.append(brace_kind(text, index))
            index += 1
            continue
        if char == "}":
            if len(stack) > 1:
                stack.pop()
            index += 1
            continue
        if is_word(text, index, "static"):
            local = any(scope in ("function", "block") for scope in stack)
            found.append((index, local))
            index += 6
            continue
        index += 1
    return found, len(stack)


def direct_init(content, constants):
    """True when `(...)` is a constructor argument, not a parameter list."""
    # A parameter declaration needs a type. Bare unknown names and nested
    # expressions are constructor arguments; known scalar types remain prototypes.
    value = content.strip()
    if value.startswith("(") or CALL_IN_INIT.search(value):
        return True
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
        return value not in TRIVIAL and value not in constants
    paren = angle = brace = 0
    index = 0
    length = len(content)
    while index < length:
        char = content[index]
        if char.isspace():
            index += 1
            continue
        if char == "(":
            paren += 1
        elif char == ")":
            paren = max(0, paren - 1)
        elif char == "<" and paren == 0:
            angle += 1
        elif char == ">" and paren == 0 and angle:
            angle -= 1
        elif char == "{":
            brace += 1
        elif char == "}":
            brace = max(0, brace - 1)
        elif paren == 0 and angle == 0 and brace == 0:
            if char == "=":
                return False
            if char in "+?/%|^!~":
                return True
            if char == "-" and not (index and content[index - 1] == ">"):
                return True
            if char.isdigit():
                previous = content[index - 1] if index else " "
                if not ident_char(previous):
                    return True
        index += 1
    return False


def strip_angles(text):
    kept = []
    depth = 0
    for char in text:
        if char == "<":
            depth += 1
        elif char == ">" and depth:
            depth -= 1
        elif depth == 0:
            kept.append(char)
    return "".join(kept)


def trivial_name(name):
    if name in TRIVIAL or name in SPECIFIER:
        return True
    return re.fullmatch(r"u?int(?:8|16|32|64|max)_t", name) is not None


def type_is_trivial(lhs):
    idents = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", strip_angles(lhs))
    if len(idents) < 2:
        return False
    return all(trivial_name(name) for name in idents[:-1])


def declarator_shape(lhs):
    stripped = strip_angles(lhs)
    return {
        "template": "<" in lhs,
        "pointer": "*" in stripped or "&" in stripped,
        "trivial": type_is_trivial(lhs),
    }


class _Parser:
    def __init__(self, text, constants):
        self.constants = constants
        self.toks = tokenize(text)
        self.i = 0

    def peek(self):
        if self.i >= len(self.toks):
            return None
        return self.toks[self.i]

    def eat(self, kind, value=None):
        tok = self.peek()
        if tok is None or tok[0] != kind:
            return False
        if value is not None and tok[1] != value:
            return False
        self.i += 1
        return True

    def parse(self):
        if not self.toks:
            return True
        if not self.expression():
            return False
        return self.peek() is None


def tokenize(text):
    tokens = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if char.isdigit():
            index = read_number(text, index)
            tokens.append(("num", ""))
            continue
        if ident_char(char):
            start = index
            index += 1
            while index < length and ident_char(text[index]):
                index += 1
            tokens.append(("id", text[start:index]))
            continue
        matched = False
        for op in OPS:
            if text.startswith(op, index):
                tokens.append(("op", op))
                index += len(op)
                matched = True
                break
        if matched:
            continue
        tokens.append(("op", char))
        index += 1
    return tokens


def read_number(text, index):
    if text.startswith(("0x", "0X"), index):
        index += 2
        while index < len(text) and text[index] in "0123456789abcdefABCDEF":
            index += 1
    else:
        while index < len(text) and text[index].isdigit():
            index += 1
    while index < len(text) and text[index] in "uUlLfF":
        index += 1
    return index


def const_name(name, constants):
    return name in {"true", "false", "nullptr", "NULL"} or name in constants


def is_constant_expr(text, constants=()):
    if text is None or text.strip() == "":
        return True
    return _Parser(text, constants).parse()


def _expression(parser):
    return _binary(parser, 0)


def _binary(parser, level):
    if level >= len(BINARIES):
        return _unary(parser)
    if not _binary(parser, level + 1):
        return False
    while parser.peek() in {("op", op) for op in BINARIES[level]}:
        parser.i += 1
        if not _binary(parser, level + 1):
            return False
    return True


def _unary(parser):
    tok = parser.peek()
    if tok == ("op", "&"):
        parser.i += 1
        return _address(parser)
    if tok == ("op", "*"):
        parser.i += 1
        _unary(parser)
        return False
    if tok in {("op", "+"), ("op", "-"), ("op", "!"), ("op", "~")}:
        parser.i += 1
        return _unary(parser)
    return _postfix(parser)


def _address(parser):
    if parser.eat("op", "("):
        return _address(parser) and parser.eat("op", ")")
    if parser.eat("op", "::"):
        if not parser.eat("id"):
            return False
    elif not parser.eat("id"):
        return False
    while True:
        if parser.eat("op", ".") or parser.eat("op", "->") or parser.eat("op", "::"):
            if not parser.eat("id"):
                return False
            continue
        if parser.eat("op", "["):
            if not _expression(parser) or not parser.eat("op", "]"):
                return False
            continue
        return True


def _postfix(parser):
    if not _primary(parser):
        return False
    while True:
        if parser.eat("op", ".") or parser.eat("op", "->") or parser.eat("op", "::"):
            if not _const_id(parser):
                return False
            continue
        if parser.eat("op", "["):
            if not _expression(parser) or not parser.eat("op", "]"):
                return False
            continue
        if parser.eat("op", "("):
            _skip_nested(parser, "(", ")")
            return False
        if parser.peek() == ("op", "{"):
            parser.i += 1
            if not _brace(parser):
                return False
            continue
        return True


def _primary(parser):
    if parser.eat("op", "{"):
        return _brace(parser)
    if parser.eat("op", "("):
        if not _expression(parser) or not parser.eat("op", ")"):
            return False
        if parser.eat("op", "{"):
            return _brace(parser)
        return True
    if parser.eat("op", "::"):
        if not _const_id(parser):
            return False
        while parser.eat("op", "::"):
            if not _const_id(parser):
                return False
        return True
    tok = parser.peek()
    if tok and tok[0] == "id" and tok[1] in {"sizeof", "alignof", "offsetof"}:
        parser.i += 1
        return parser.eat("op", "(") and _skip_nested(parser, "(", ")")
    if tok and tok[0] == "id" and tok[1] in {
        "static_cast", "const_cast", "reinterpret_cast",
    }:
        parser.i += 1
        return _cast(parser)
    if tok and tok[0] == "id":
        parser.i += 1
        return const_name(tok[1], parser.constants)
    if tok and tok[0] == "num":
        parser.i += 1
        return True
    return False


def _const_id(parser):
    tok = parser.peek()
    if tok is None or tok[0] != "id" or not const_name(tok[1], parser.constants):
        return False
    parser.i += 1
    return True


def _cast(parser):
    if not (parser.eat("op", "<") and _skip_nested(parser, "<", ">")):
        return False
    if not parser.eat("op", "("):
        return False
    if not _expression(parser):
        return False
    return parser.eat("op", ")")


def _skip_nested(parser, open_op, close_op):
    """The opening token is already consumed. `>>` closes two angles."""
    depth = 1
    while parser.peek() is not None and depth:
        tok = parser.peek()
        parser.i += 1
        if tok == ("op", open_op):
            depth += 1
        elif tok == ("op", close_op):
            depth -= 1
        elif close_op == ">" and tok == ("op", ">>"):
            depth -= 2
    return depth == 0


def _brace(parser):
    if parser.eat("op", "}"):
        return True
    while True:
        if parser.eat("op", "."):
            if not parser.eat("id") or not parser.eat("op", "="):
                return False
        elif parser.eat("op", "["):
            if not _expression(parser) or not parser.eat("op", "]"):
                return False
            parser.eat("op", "=")
        if parser.peek() in {("op", ","), ("op", "}")}:
            pass
        elif not _expression(parser):
            return False
        if parser.eat("op", ","):
            if parser.eat("op", "}"):
                return True
            continue
        return parser.eat("op", "}")


# Bind methods used by the free functions above. Keeping the parser's
# recursion in functions holds each one under the size limit.
_Parser.expression = lambda self: _expression(self)


def empty_initializer(initializer):
    if initializer is None:
        return True
    return "".join(initializer.split()) in ("", "{}")


def scan_declaration(text, static_at, constants=()):
    """None when `static` starts a function. Otherwise lhs and initializer."""
    index = static_at + 6
    length = len(text)
    paren = brace = 0
    equals = None
    brace_at = None
    top_open = top_close = None
    end = None
    while index < length:
        char = text[index]
        if char == "(":
            if paren == 0 and brace == 0 and equals is None and brace_at is None:
                top_open = index
            paren += 1
        elif char == ")":
            paren -= 1
            if paren == 0 and top_open is not None and top_close is None and brace == 0:
                top_close = index
        elif char == "{":
            if paren == 0 and brace == 0:
                if top_open is not None and equals is None:
                    return None
                brace_at = index
                brace = 1
                index += 1
                continue
            brace += 1
        elif char == "}":
            brace = max(0, brace - 1)
        elif char == "=" and paren == 0 and brace == 0 and equals is None:
            equals = index
        elif char == ";" and paren == 0 and brace == 0:
            end = index
            break
        index += 1
    if end is None:
        return None
    if top_open is not None and equals is None and brace_at is None:
        content = text[top_open + 1:top_close]
        if not direct_init(content, constants):
            return None
        return text[static_at + 6:top_open], content
    if equals is not None:
        return text[static_at + 6:equals], text[equals + 1:end]
    if brace_at is not None:
        return text[static_at + 6:brace_at], text[brace_at:end]
    return text[static_at + 6:end], None


def needs_guard(lhs, initializer, constants=()):
    shape = declarator_shape(lhs)
    if shape["pointer"]:
        template_object = False
    else:
        template_object = shape["template"]
    if template_object:
        return True
    if empty_initializer(initializer):
        return not shape["pointer"] and not shape["trivial"] and not shape["template"]
    return not is_constant_expr(initializer, constants)


def dynamic_static_findings(text, external_constants=()):
    text = expand_macros(text)
    constants = constant_context(text, is_constant_expr, external_constants)
    findings = []
    statics, _depth = walk_scopes(text)
    for offset, local in statics:
        if not local:
            continue
        parsed = scan_declaration(text, offset, constants)
        if parsed is None:
            continue
        lhs, initializer = parsed
        if not needs_guard(lhs, initializer, constants):
            continue
        shown = "static" + lhs
        if initializer:
            compact = "".join(initializer.split())
            if compact.startswith("{"):
                shown += initializer
            else:
                shown += " =" + initializer
        findings.append({
            "line": line_number(text, offset),
            "kind": "static-dynamic",
            "detail": snippet(shown, 0, len(shown)),
        })
    return findings


def final_scope_depth(text):
    _statics, depth = walk_scopes(text)
    return depth

