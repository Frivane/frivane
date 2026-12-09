"""Small source context for the offline static-initializer check.

This is deliberately not a C++ preprocessor or type checker. Expand ordinary
object/function macros in the inspected source, preserve physical line numbers,
and collect declarations that prove an identifier constant. Unknown expressions
stay dynamic; capitalization is never evidence of a constant expression.
"""

from functools import lru_cache
from pathlib import Path
import re

IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
DEFINE = re.compile(r"^\s*#\s*define\s+(" + IDENT + r")(\(([^\n]*?)\))?[^\S\n]*(.*)$")
SCALAR = r"(?:bool|char|short|int|long|unsigned|signed|size_t|u?int\d+_t|auto)"
CONSTANT = re.compile(
    r"\b(?:constexpr|const)\s+(?:" + SCALAR + r"\s+)+(" + IDENT + r")\s*=\s*([^;]+);"
)
VALUE = re.compile(r"\b" + SCALAR + r"\s*(?:[&*]\s*)?(" + IDENT + r")\b")


def macro_arguments(text, opened):
    depth = 1
    start = opened + 1
    parts = []
    for index in range(start, len(text)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                parts.append(text[start:index])
                return parts, index + 1
        elif char == "," and depth == 1:
            parts.append(text[start:index])
            start = index + 1
    return None, opened


def expand_line(text, macros, active=frozenset(), used=None, unsupported=None):
    output = []
    cursor = 0
    for match in re.finditer(IDENT, text):
        if match.start() < cursor:
            continue
        name = match[0]
        if name not in macros:
            continue
        if name in active:
            if unsupported is not None:
                unsupported.add("recursive macro expansion: " + name)
            continue
        if used is not None:
            used.add(name)
        parameters, body = macros[name]
        end = match.end()
        if parameters is not None:
            opened = end
            while opened < len(text) and text[opened].isspace():
                opened += 1
            if opened == len(text) or text[opened] != "(":
                continue
            arguments, end = macro_arguments(text, opened)
            if arguments is None or len(arguments) != len(parameters):
                if unsupported is not None:
                    unsupported.add("unclosed or unsupported function macro invocation: " + name)
                continue
            replacements = dict(zip(parameters, arguments))
            body = re.sub(IDENT, lambda item: replacements.get(item[0], item[0]), body)
        if unsupported is not None:
            if "#" in body or (parameters is not None and
                               any(not re.fullmatch(IDENT, item) for item in parameters)):
                unsupported.add("macro token paste, stringification or variadic parameters: " + name)
        output.append(text[cursor:match.start()])
        output.append(expand_line(body, macros, active | {name}, used, unsupported))
        cursor = end
    output.append(text[cursor:])
    return "".join(output)


def expand_macros(text, changed_lines=None, unsupported=None):
    macros = {}
    origins = {}
    propagated = set(changed_lines or ())
    number = 1
    output = []
    lines = iter(text.splitlines(keepends=True))
    for line in lines:
        consumed = max(1, line.count("\n"))
        physical_line = line
        while line.rstrip("\n").endswith("\\"):
            following = next(lines, "")
            if not following:
                break
            line = line.rstrip("\n")[:-1] + following
            consumed += following.count("\n")
        reasons = set()
        if "##" in line or "%:%:" in line:
            reasons.add("macro token paste")
        if physical_line.rstrip("\n").endswith("\\") and not DEFINE.fullmatch(line.rstrip("\n")):
            reasons.add("line splicing outside macro definition")
        match = DEFINE.fullmatch(line.rstrip("\n"))
        if match:
            parameters = None if match[2] is None else match[3].split(",")
            if parameters is not None:
                parameters = [item.strip() for item in parameters if item.strip()]
            if "#" in match[4] or (parameters is not None and
                                    any(not re.fullmatch(IDENT, item) for item in parameters)):
                reasons.add("macro stringification, token paste or variadic parameters")
            macros[match[1]] = parameters, match[4]
            origins[match[1]] = set(range(number, number + consumed))
            output.append("\n" * consumed)
        elif re.match(r"\s*#", line):
            directive = re.match(r"\s*#\s*(" + IDENT + ")", line)
            if directive is None or directive[1] not in {
                    "include", "if", "ifdef", "ifndef", "else", "elif", "endif", "pragma", "error"}:
                reasons.add("unsupported preprocessor directive")
            output.append("\n" * consumed)
        else:
            used = set()
            expanded = expand_line(line.rstrip("\n"), macros, used=used, unsupported=reasons)
            # Include arguments on following physical lines in patch provenance.
            if reasons and changed_lines is not None:
                remaining = "\n".join(text.splitlines()[number - 1:])
                for call in re.finditer(r"(" + IDENT + r")\s*\(", line):
                    if call[1] not in macros or macros[call[1]][0] is None:
                        continue
                    opened = call.end() - 1
                    if macro_arguments(line, opened)[0] is not None:
                        continue
                    arguments, end = macro_arguments(remaining, opened)
                    span = remaining[:end].count("\n") if arguments is not None else remaining.count("\n")
                    if set(range(number, number + span + 1)) & propagated:
                        propagated.add(number)
            if any(origins[name] & propagated for name in used):
                propagated.add(number)
            output.append(expanded + "\n" * consumed)
        relevant = changed_lines is None or bool(set(range(number, number + consumed)) & propagated)
        if unsupported is not None and relevant:
            unsupported.extend({"line": number, "kind": "unsupported construct", "detail": reason}
                               for reason in sorted(reasons))
        number += consumed
    expanded = "".join(output)
    return expanded if changed_lines is None else (expanded, propagated)


def declared_constants(text, constant_expr, initial=()):
    names = set(initial)
    for match in re.finditer(r"\benum\b[^;{}]*\{([^}]+)\}", text):
        for entry in match[1].split(","):
            name = re.match(r"\s*(" + IDENT + r")\b", entry)
            if name:
                names.add(name[1])
    # A non-reference non-type template parameter is a constant expression.
    for match in re.finditer(r"\btemplate\s*<([^>]+)>", text):
        for parameter in match[1].split(","):
            value = re.fullmatch(r"\s*" + SCALAR + r"\s+(" + IDENT + r")\s*", parameter)
            if value:
                names.add(value[1])
    candidates = [(match[1], match[2]) for match in CONSTANT.finditer(text)]
    for _ in range(len(candidates) + 1):
        added = {name for name, value in candidates if constant_expr(value, names)} - names
        if not added:
            break
        names.update(added)
    return names


@lru_cache(maxsize=1)
def header_constants(constant_expr, strip_source):
    root = Path(__file__).resolve().parents[3] / "third_party/aws-lc-sys/aws-lc"
    sources = []
    for directory in (root / "include", root / "ssl"):
        for path in sorted(directory.rglob("*.h")):
            sources.append(path.read_text(encoding="utf-8"))
    sources.append((root / "crypto/internal.h").read_text(encoding="utf-8"))
    text = strip_source("\n".join(sources))
    # Object macros are checked as expressions, not accepted by their names.
    candidates = []
    for line in text.splitlines():
        match = DEFINE.fullmatch(line)
        if match and match[2] is None:
            candidates.append(f"constexpr int {match[1]} = {match[4]};")
    return frozenset(declared_constants(text + "\n" + "\n".join(candidates), constant_expr))


def constant_context(text, constant_expr, external=()):
    names = declared_constants(text, constant_expr, external)
    # Template value parameters are constant only within their template;
    # an ordinary parameter with the same spelling must still be dynamic.
    declarations = re.sub(r"\btemplate\s*<[^>]+>", "", text)
    # Remove only the proven declaration, never every occurrence of its name.
    # A same-named parameter or local variable invalidates the global proof.
    declarations = CONSTANT.sub(
        lambda match: " " * len(match[0]) if constant_expr(match[2], names) else match[0], declarations)
    runtime = {match[1] for match in VALUE.finditer(declarations)}
    return names - runtime
