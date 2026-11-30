"""Bounded Rust source inspection, NOT a Rust parser or data-flow proof.

Understands balanced groups, comments, ordinary/raw strings, literal +/concat!,
argument arrays and literal format! substitution (including argument order).
Checks one statement/call, never borrows -k from a different statement.
Cannot resolve variables, functions, cfg/macro expansion, imports or strings
assembled across statements/files. Dynamic command/flag construction needs Rust
tests and review; a source PASS does not qualify installed sudo policy.
Literal evidence within one statement is an approximation, not type checking:
unrelated strings in that statement may be conflated. Other macros/format specs
are not evaluated; unsupported relevant format! syntax fails for explicit review.
"""
from dataclasses import dataclass, field
import re
import string


@dataclass
class Node:
    kind: str
    value: str
    offset: int
    children: list = field(default_factory=list)


def decode_literal(value):
    out, i = [], 0
    escapes = {'n': '\n', 'r': '\r', 't': '\t', '0': '\0', '\\': '\\', '"': '"', "'": "'"}
    while i < len(value):
        if value[i] != '\\':
            out.append(value[i])
            i += 1
            continue
        i += 1
        char = value[i]
        if char in '\r\n':
            while i < len(value) and value[i].isspace():
                i += 1
        elif char == 'x':
            out.append(chr(int(value[i + 1:i + 3], 16)))
            i += 3
        elif char == 'u' and value[i + 1:i + 2] == '{':
            end = value.index('}', i + 2)
            out.append(chr(int(value[i + 2:end].replace('_', ''), 16)))
            i = end + 1
        elif char in escapes:
            out.append(escapes[char])
            i += 1
        else:
            raise ValueError('unsupported Rust string escape needs explicit review')
    return ''.join(out)


def tokens(source):
    out, i = [], 0
    while i < len(source):
        if source[i].isspace():
            i += 1
            continue
        if source.startswith('//', i):
            end = source.find('\n', i)
            i = len(source) if end < 0 else end
            continue
        if source.startswith('/*', i):
            depth, i = 1, i + 2
            while depth and i < len(source):
                if source.startswith('/*', i):
                    depth, i = depth + 1, i + 2
                elif source.startswith('*/', i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            if depth:
                raise ValueError('unterminated Rust comment')
            continue
        raw = re.match(r'(?:br|r)(#*)"', source[i:])
        if raw:
            start = i + raw.end()
            end = source.find('"' + raw[1], start)
            if end < 0:
                raise ValueError('unterminated Rust raw string')
            out.append(Node('str', source[start:end], i))
            i = end + 1 + len(raw[1])
            continue
        literal = re.match(r'(?:b|c)?"((?:\\.|[^"\\])*)"', source[i:], re.S)
        if literal:
            value = decode_literal(literal[1])
            out.append(Node('str', value, i))
            i += literal.end()
            continue
        char = re.match(r"b?'(?:\\.|[^'\\\n])'", source[i:])
        if char:
            out.append(Node('other', '', i))
            i += char.end()
            continue
        word = re.match(r'[A-Za-z_][A-Za-z_0-9]*', source[i:])
        value = word[0] if word else source[i]
        out.append(Node('word' if word else 'punct', value, i))
        i += len(value)
    return out


def groups(items):
    root = Node('group', '', 0, [])
    stack = [root]
    closing = {'(': ')', '[': ']', '{': '}'}
    for item in items:
        if item.kind == 'punct' and item.value in closing:
            group = Node('group', item.value, item.offset, [])
            stack[-1].children.append(group)
            stack.append(group)
        elif item.kind == 'punct' and item.value in closing.values():
            if len(stack) == 1 or closing[stack[-1].value] != item.value:
                raise ValueError('unbalanced Rust delimiters')
            stack.pop()
        else:
            stack[-1].children.append(item)
    if len(stack) != 1:
        raise ValueError('unbalanced Rust delimiters')
    return root


def arguments(items):
    result = [[]]
    for item in items:
        if item.value == ',' and item.kind == 'punct':
            result.append([])
        else:
            result[-1].append(item)
    return [part for part in result if part]


def render(items):
    """Literal evidence in evaluation order; unknown expressions stay opaque."""
    fragments, i = [], 0
    while i < len(items):
        item = items[i]
        if (item.value in ('format', 'concat') and i + 2 < len(items)
                and items[i + 1].value == '!' and items[i + 2].kind == 'group'):
            args = arguments(items[i + 2].children)
            values = [render(arg) or '<dynamic>' for arg in args]
            if item.value == 'concat':
                fragments.append(''.join(values))
            elif args and len(args[0]) == 1 and args[0][0].kind == 'str':
                positional, named = [], {}
                for arg, value in zip(args[1:], values[1:]):
                    if len(arg) >= 3 and arg[1].value == '=':
                        named[arg[0].value] = render(arg[2:]) or '<dynamic>'
                    else:
                        positional.append(value)
                try:
                    fragments.append(string.Formatter().vformat(values[0], positional, SafeNames(named)))
                except (ValueError, IndexError, KeyError):
                    raise ValueError('unsupported Rust format needs explicit source review') from None
            else:
                raise ValueError('nonliteral format template needs explicit source review')
            i += 3
            continue
        if item.kind == 'str':
            value = item.value
            while i + 2 < len(items) and items[i + 1].value == '+' and items[i + 2].kind == 'str':
                value += items[i + 2].value
                i += 2
            fragments.append(value)
        elif item.kind == 'group' and item.value != '{':
            fragments.append(render(item.children))
        i += 1
    return ' '.join(fragments)


class SafeNames(dict):
    def __missing__(self, key):
        return '<dynamic>'


def expressions(group):
    def nested_blocks(node):
        for child in node.children:
            if child.kind == 'group' and child.value == '{':
                yield from expressions(child)
            elif child.kind == 'group':
                yield from nested_blocks(child)

    part = []
    for item in group.children:
        macro_args = (len(part) >= 2 and part[-1].value == '!'
                      and part[-2].value in ('format', 'concat'))
        if item.kind == 'group' and item.value == '{' and not macro_args:
            if part:
                yield part
                part = []
            yield from expressions(item)
        elif item.kind == 'punct' and item.value == ';':
            if part:
                yield part
                part = []
        else:
            if item.kind == 'group':
                yield from nested_blocks(item)
            part.append(item)
    if part:
        yield part


def password_sudo_expressions(source):
    for expression in expressions(groups(tokens(source))):
        # Ignore expressions without even literal command/flag evidence. This
        # also avoids claiming support for unrelated Rust formatting macros.
        def literals(nodes):
            return ' '.join(n.value if n.kind == 'str' else literals(n.children) for n in nodes)
        evidence = literals(expression)
        compact = evidence.replace(' ', '')
        if 'sudo' not in compact or '-S' not in compact:
            continue
        value = render(expression)
        if 'sudo' in value and '-S' in value:
            yield source.count('\n', 0, expression[0].offset) + 1, value


def resets_before_password(value):
    words = re.findall(r'(?<![\w-])(?:sudo|-[kS])(?![\w-])|--', value)
    reset, sudo, checks = False, False, []
    for word in words:
        if word == 'sudo':
            reset, sudo = False, True
        elif word == '--':
            sudo = False
        elif sudo and word == '-k':
            reset = True
        elif sudo and word == '-S':
            checks.append(reset)
    return bool(checks) and all(checks)
