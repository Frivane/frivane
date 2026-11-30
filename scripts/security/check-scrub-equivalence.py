#!/usr/bin/env python3
"""Prove that a fleet-scrub edit is only a configuration substitution.

For every requested path the old bytes (``--base``) and the new bytes
(``--head``) are compared after one reviewed, deterministic normalization of
the new side, which is then required to equal the old side:

* ``${AEGIS_...}`` placeholders are rendered with the private binding (old
  literal) of each variable. Python renders only inside literal calls of the
  reviewed ``_aegis_fleet`` helper (exactly what runs at import/call time);
  shell text also accepts the ``${AEGIS_...:?message}`` form.
* Declared documentation addresses map back to the private address they
  replaced.
* A digest of a dependency that is itself proven equivalent (fixed point)
  maps back to the dependency's old digest; an integer equal to that
  dependency's new size maps back to its old size, only in a file in which
  that dependency's digest was rebound.
* Python only: the top-level helper is removed when its exact source is one
  of the reviewed editions; a module constant ``_AEGIS_NAME`` bound once to a
  helper literal is inlined into its loads (including f-strings); adjacent
  string literals of an ``+`` chain and of an f-string are joined on both
  sides. AST dumps (without positions) and comment tokens must be equal.
  Formatting (whitespace, line breaks, quote style) is outside the claim.
* Exactly listed scrub comment lines may be added; any other comment change
  is a difference.
* Trust-anchor externalization (Python): ``NAME = Path(_aegis_fleet(
  '${X_KNOWN_HOSTS}'))`` with ``NAME_SHA = _aegis_fleet('${X_KNOWN_HOSTS_SHA256}')``
  is equivalent to the old in-repository pin ``NAME = <path of this file's
  directory>/<file>`` with ``NAME_SHA = '<digest>'`` only when the old file at
  ``--base`` has exactly that digest. The operator then requires the same
  trust-anchor bytes from local configuration instead of from Git. An old
  ``NAME_BYTES = <int>`` equal to that file's size may likewise become
  ``int(_aegis_fleet('${X_KNOWN_HOSTS_BYTES}'))``, optionally followed by the
  exact added refusal ``if not 0 < NAME_BYTES <= <limit>: raise ValueError(...)``
  (stricter, never weaker).

Bindings are private: a JSON object read from an external file::

    {"variables": {"AEGIS_STAND_HOME": ["<old literal>", ...], ...},
     "documentation": {"<documentation address>": "<old private address>"},
     "fixtures": {"<synthetic absolute path>": "<old private path>"}}

Each variable may have several candidate literals (one per historical
deployment); every combination is tried per file and only the candidate
index is reported. The receipt and diagnostics contain paths, digests,
variable names, counts and verdicts, never a binding value or source line.
"""
import argparse
import ast
import hashlib
import io
import itertools
import json
from pathlib import Path
import re
import subprocess
import sys
import tokenize


SCHEMA = 'aegis_fleet_scrub_equivalence_v1'
PLACEHOLDER = re.compile(r'\$\{(AEGIS_[A-Z0-9_]+)\}')
SHELL_PLACEHOLDER = re.compile(r'\$\{(AEGIS_[A-Z0-9_]+)(?::\?[^}\n]*)?\}')
HEX64 = re.compile(r'(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])')
MODULE_CONSTANT = re.compile(r'_AEGIS_[A-Z0-9_]+')
ANCHOR_PATH = re.compile(r'\$\{(AEGIS_[A-Z0-9_]+_KNOWN_HOSTS)\}')
ANCHOR_SHA = re.compile(r'\$\{(AEGIS_[A-Z0-9_]+_KNOWN_HOSTS_SHA256)\}')
ANCHOR_BYTES = re.compile(r'\$\{(AEGIS_[A-Z0-9_]+_KNOWN_HOSTS_BYTES)\}')
ANCHOR_SENTINEL = '\0external-trust-anchor\0'
HELPER_NAME = '_aegis_fleet'
HELPER_COMMENT = '# Standalone laboratory payloads deliberately do not import a repository helper.'
# Exact source digests of the two reviewed helper editions (CHG-2026-11-15/16).
# 413b75a8: placeholder resolver; abe78f1c: the same plus canonical IPv4 for
# AEGIS_FLEET_*_HOST values. Any other helper body is not a substitution.
REVIEWED_HELPERS = {
    '413b75a8b7c74f1db802d4f4039c38507b319460e86b83446bc49ab1f316bd6c': 'resolver-v1',
    'abe78f1c5d67e6daca1df3b15bb4132f11a775c24196ad9075a39075df89ce5a': 'resolver-v2-ipv4',
}
# Comment lines the scrub may add verbatim; they carry no executable meaning.
REVIEWED_COMMENTS = frozenset((
    '# Standalone payload: all fleet endpoints are supplied externally.',
    '# Template only: render endpoints from external local configuration before use.',
    '# Explicit local configuration is required before any host action.',
    '# Explicit synthetic endpoints for these offline source contracts.',
    '# Laboratory imports require explicit synthetic configuration, not fleet defaults.',
    '# Synthetic fleet fixtures only; never inherit live endpoints.',
    '# Explicit synthetic endpoint for the laboratory module under test.',
))
REASON_STAGE = {'unparsed': 0, 'ast-differs': 2, 'text-differs': 2, 'comment-differs': 3}
MAX_COMBINATIONS = 4096
MAX_BYTES = 8 * 1024 * 1024


class Differs(Exception):
    """A non-substitution difference; the message is a class, never content."""


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def bump(counts, name, number=1):
    if number:
        counts[name] = counts.get(name, 0) + number


def load_bindings(path):
    raw = Path(path).read_bytes()
    if len(raw) > 1024 * 1024:
        raise ValueError('bindings_too_large')
    data = json.loads(raw.decode('utf-8'))
    if not isinstance(data, dict):
        raise ValueError('bindings_shape')
    variables = data.get('variables')
    documentation = data.get('documentation', {})
    fixtures = data.get('fixtures', {})
    if (not isinstance(variables, dict) or not variables or
            not isinstance(documentation, dict) or not isinstance(fixtures, dict)):
        raise ValueError('bindings_shape')
    for name, values in variables.items():
        if (not PLACEHOLDER.fullmatch('${' + str(name) + '}') or
                not isinstance(values, list) or not values or
                any(not isinstance(v, str) or not v or '${' in v for v in values) or
                len(values) != len(set(values))):
            raise ValueError('bindings_variable_shape')
    for key, value in documentation.items():
        if not all(isinstance(x, str) and re.fullmatch(r'[0-9]{1,3}(?:\.[0-9]{1,3}){3}', x)
                   for x in (key, value)):
            raise ValueError('bindings_documentation_shape')
    for key, value in fixtures.items():
        if not all(isinstance(x, str) and re.fullmatch(r'(?:/[A-Za-z0-9_.-]+){2,8}', x)
                   for x in (key, value)):
            raise ValueError('bindings_fixture_shape')
    return {'variables': variables, 'documentation': documentation, 'fixtures': fixtures}


class Substitution:
    """Rendering context of one candidate binding for one file."""

    def __init__(self, binding, documentation, pins, counts, fixtures=None):
        self.binding = binding
        self.documentation = [
            (re.compile(r'(?<![0-9.])' + re.escape(public) + r'(?![0-9])'), private)
            for public, private in documentation.items()]
        # Synthetic fixture paths that replaced a private path verbatim.
        self.documentation += [
            (re.compile(r'(?<![A-Za-z0-9_./-])' + re.escape(public) + r'(?![A-Za-z0-9_-])'), private)
            for public, private in (fixtures or {}).items()]
        # head digest -> (base digest, head size, base size) of a dependency
        # that is itself proven equivalent in an earlier fixed-point round.
        self.pins = pins or {}
        self.rebound = set()
        self.counts = counts

    def placeholders(self, text, pattern=PLACEHOLDER):
        def replace(match):
            name = match.group(1)
            if name not in self.binding:
                raise Differs('unbound-variable:' + name)
            bump(self.counts, name)
            return self.binding[name]
        return pattern.sub(replace, text)

    def addresses(self, text):
        for pattern, private in self.documentation:
            text, number = pattern.subn(private, text)
            bump(self.counts, 'documentation-address', number)
        return text

    def digests(self, text):
        def replace(match):
            entry = self.pins.get(match.group())
            if entry is None:
                return match.group()
            bump(self.counts, 'dependency-pins')
            self.rebound.add(match.group())
            return entry[0]
        return HEX64.sub(replace, text) if self.pins else text

    def sizes(self):
        return {self.pins[h][1]: self.pins[h][2] for h in self.rebound
                if self.pins[h][1] != self.pins[h][2]}

    def literal(self, text, pattern=PLACEHOLDER):
        return self.digests(self.addresses(self.placeholders(text, pattern)))


class Render(ast.NodeTransformer):
    def __init__(self, substitution, constants):
        self.s = substitution
        self.constants = constants

    def visit_Call(self, node):
        if isinstance(node.func, ast.Name) and node.func.id == HELPER_NAME:
            if (len(node.args) != 1 or node.keywords or
                    not isinstance(node.args[0], ast.Constant) or
                    not isinstance(node.args[0].value, (str, bytes))):
                raise Differs('helper-call-not-literal')
            value = node.args[0].value
            if isinstance(value, bytes):
                rendered = self.s.literal(value.decode('utf-8')).encode('utf-8')
            else:
                rendered = self.s.literal(value)
            bump(self.s.counts, 'helper-calls')
            return ast.copy_location(ast.Constant(rendered), node)
        return self.generic_visit(node)

    def visit_Name(self, node):
        if node.id == HELPER_NAME:
            raise Differs('helper-used-outside-literal-call')
        if node.id in self.constants:
            if not isinstance(node.ctx, ast.Load):
                raise Differs('module-constant-reassigned')
            bump(self.s.counts, 'module-constant-loads')
            return ast.copy_location(ast.Constant(self.constants[node.id]), node)
        return node

    def visit_Constant(self, node):
        if isinstance(node.value, str):
            value = self.s.digests(self.s.addresses(node.value))
            if value != node.value:
                return ast.copy_location(ast.Constant(value), node)
        return node


class Sizes(ast.NodeTransformer):
    def __init__(self, sizes, counts):
        self.sizes = sizes
        self.counts = counts

    def visit_Constant(self, node):
        if type(node.value) is int and node.value in self.sizes:
            bump(self.counts, 'dependency-sizes')
            return ast.copy_location(ast.Constant(self.sizes[node.value]), node)
        return node


class JoinLiterals(ast.NodeTransformer):
    """Join adjacent string literals in ``+`` chains and f-strings."""

    def __init__(self):
        self.joined = 0

    def visit_JoinedStr(self, node):
        self.generic_visit(node)
        parts = []
        for value in node.values:
            if (isinstance(value, ast.FormattedValue) and value.conversion == -1 and
                    value.format_spec is None and isinstance(value.value, ast.Constant) and
                    isinstance(value.value.value, str)):
                value = ast.Constant(value.value.value)
                self.joined += 1
            if (parts and isinstance(value, ast.Constant) and
                    isinstance(parts[-1], ast.Constant)):
                parts[-1] = ast.Constant(parts[-1].value + value.value)
            else:
                parts.append(value)
        if all(isinstance(p, ast.Constant) for p in parts):
            return ast.Constant(''.join(p.value for p in parts))
        node.values = parts
        return node

    def visit_BinOp(self, node):
        self.generic_visit(node)
        if not isinstance(node.op, ast.Add):
            return node
        operands = []

        def flatten(item):
            if isinstance(item, ast.BinOp) and isinstance(item.op, ast.Add):
                flatten(item.left)
                flatten(item.right)
            else:
                operands.append(item)
        flatten(node)
        if not any(isinstance(o, ast.Constant) and isinstance(o.value, (str, bytes))
                   for o in operands):
            return node
        merged = []
        for item in operands:
            if (merged and isinstance(item, ast.Constant) and
                    isinstance(merged[-1], ast.Constant) and
                    type(item.value) is type(merged[-1].value) and
                    isinstance(item.value, (str, bytes))):
                merged[-1] = ast.Constant(merged[-1].value + item.value)
                self.joined += 1
            else:
                merged.append(item)
        result = merged[0]
        for item in merged[1:]:
            result = ast.BinOp(result, ast.Add(), item)
        return result


def strip_helper(source):
    """Remove the reviewed top-level helper and its marker comment."""
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    editions = []
    keep_body = []
    drop = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == HELPER_NAME:
            segment = ast.get_source_segment(source, node)
            edition = REVIEWED_HELPERS.get(sha(segment.encode('utf-8')))
            if edition is None or node.decorator_list:
                raise Differs('helper-not-reviewed')
            editions.append(edition)
            drop.update(range(node.lineno, node.end_lineno + 1))
            before = node.lineno - 1
            while before >= 1 and not lines[before - 1].strip():
                before -= 1
            if before >= 1 and lines[before - 1].strip() == HELPER_COMMENT:
                drop.add(before)
            continue
        keep_body.append(node)
    if len(editions) > 1:
        raise Differs('helper-duplicated')
    tree.body = keep_body
    text = ''.join(line for number, line in enumerate(lines, 1) if number not in drop)
    return tree, text, (editions[0] if editions else None)


def module_constants(tree, substitution):
    """Inline ``_AEGIS_NAME = _aegis_fleet('<literal>')`` bound exactly once."""
    found = {}
    body = []
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1 and
                isinstance(node.targets[0], ast.Name) and
                MODULE_CONSTANT.fullmatch(node.targets[0].id)):
            name = node.targets[0].id
            value = node.value
            if (name in found or not isinstance(value, ast.Call) or
                    not isinstance(value.func, ast.Name) or value.func.id != HELPER_NAME or
                    len(value.args) != 1 or value.keywords or
                    not isinstance(value.args[0], ast.Constant) or
                    not isinstance(value.args[0].value, str)):
                raise Differs('module-constant-not-literal')
            found[name] = substitution.literal(value.args[0].value)
            bump(substitution.counts, 'module-constants')
            continue
        body.append(node)
    tree.body = body
    return found


def helper_literal(node):
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and
            node.func.id == HELPER_NAME and len(node.args) == 1 and not node.keywords and
            isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
        return node.args[0].value
    return None


def module_assignments(tree):
    found = {}
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1 and
                isinstance(node.targets[0], ast.Name)):
            found.setdefault(node.targets[0].id, []).append(node)
    return found


def anchor_path(expression, local_names, directory):
    """Repository path of ``Path(__file__)...`` forms used for in-repo pins."""
    def is_file(node):
        return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and
                node.func.id == 'Path' and len(node.args) == 1 and
                isinstance(node.args[0], ast.Name) and node.args[0].id == '__file__')

    def is_directory(node):
        while isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                node.func.attr == 'resolve' and not node.args:
            node = node.func.value
        if isinstance(node, ast.Attribute) and node.attr == 'parent':
            inner = node.value
            while isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) and \
                    inner.func.attr == 'resolve' and not inner.args:
                inner = inner.func.value
            return is_file(inner)
        return isinstance(node, ast.Name) and node.id in local_names
    name = None
    if (isinstance(expression, ast.Call) and isinstance(expression.func, ast.Attribute) and
            expression.func.attr == 'with_name' and is_file(expression.func.value) and
            len(expression.args) == 1 and isinstance(expression.args[0], ast.Constant)):
        name = expression.args[0].value
    elif (isinstance(expression, ast.BinOp) and isinstance(expression.op, ast.Div) and
            is_directory(expression.left) and isinstance(expression.right, ast.Constant)):
        name = expression.right.value
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', name):
        return None
    return (directory + '/' + name) if directory else name


def externalized_anchors(old_tree, new_tree, path, resolver, counts):
    """Replace proven in-repo -> external known_hosts pins by one sentinel."""
    new_names = module_assignments(new_tree)
    old_names = module_assignments(old_tree)
    directory = path.rsplit('/', 1)[0] if '/' in path else ''
    local_names = set()
    for name, nodes in old_names.items():
        if len(nodes) == 1 and anchor_path(ast.BinOp(nodes[0].value, ast.Div(),
                                                     ast.Constant('x')), set(), '') is not None:
            local_names.add(name)
    for name, nodes in new_names.items():
        sha_nodes = new_names.get(name + '_SHA', [])
        if len(nodes) != 1 or len(sha_nodes) != 1:
            continue
        value = nodes[0].value
        if not (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and
                value.func.id == 'Path' and len(value.args) == 1):
            continue
        literal = helper_literal(value.args[0])
        digest_literal = helper_literal(sha_nodes[0].value)
        if (literal is None or digest_literal is None or not ANCHOR_PATH.fullmatch(literal) or
                ANCHOR_SHA.fullmatch(digest_literal) is None or
                ANCHOR_SHA.fullmatch(digest_literal).group(1) !=
                ANCHOR_PATH.fullmatch(literal).group(1) + '_SHA256'):
            continue
        old_nodes, old_sha = old_names.get(name, []), old_names.get(name + '_SHA', [])
        if len(old_nodes) != 1 or len(old_sha) != 1:
            raise Differs('trust-anchor-unpaired')
        repository_path = anchor_path(old_nodes[0].value, local_names, directory)
        digest = old_sha[0].value
        if (repository_path is None or not isinstance(digest, ast.Constant) or
                not isinstance(digest.value, str) or resolver is None):
            raise Differs('trust-anchor-not-static')
        raw = resolver(repository_path)
        if raw is None or sha(raw) != digest.value:
            raise Differs('trust-anchor-digest-mismatch')
        for node in (nodes[0], sha_nodes[0], old_nodes[0], old_sha[0]):
            node.value = ast.Constant(ANCHOR_SENTINEL)
        bump(counts, 'trust-anchors-externalized')
        size_nodes, old_size = new_names.get(name + '_BYTES', []), old_names.get(name + '_BYTES', [])
        if not size_nodes:
            continue
        expected = ANCHOR_PATH.fullmatch(literal).group(1) + '_BYTES'
        value = size_nodes[0].value
        size_literal = (helper_literal(value.args[0]) if isinstance(value, ast.Call) and
                        isinstance(value.func, ast.Name) and value.func.id == 'int' and
                        len(value.args) == 1 and not value.keywords else None)
        if (len(size_nodes) != 1 or len(old_size) != 1 or size_literal is None or
                size_literal != '${' + expected + '}' or
                not isinstance(old_size[0].value, ast.Constant) or
                type(old_size[0].value.value) is not int or
                old_size[0].value.value != len(raw)):
            raise Differs('trust-anchor-size-not-equivalent')
        size_nodes[0].value = ast.Constant(ANCHOR_SENTINEL)
        old_size[0].value = ast.Constant(ANCHOR_SENTINEL)
        bump(counts, 'trust-anchor-sizes-externalized')
        index = new_tree.body.index(size_nodes[0])
        if index + 1 < len(new_tree.body) and bound_refusal(new_tree.body[index + 1], name + '_BYTES'):
            del new_tree.body[index + 1]
            bump(counts, 'trust-anchor-size-bounds-added')
    return counts


def bound_refusal(node, name):
    """``if not 0 < NAME <= <int>: raise ValueError(<str>)`` and nothing else."""
    if not (isinstance(node, ast.If) and not node.orelse and len(node.body) == 1):
        return False
    test, body = node.test, node.body[0]
    return (isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and
            isinstance(test.operand, ast.Compare) and
            isinstance(test.operand.left, ast.Constant) and test.operand.left.value == 0 and
            [type(o) for o in test.operand.ops] == [ast.Lt, ast.LtE] and
            isinstance(test.operand.comparators[0], ast.Name) and
            test.operand.comparators[0].id == name and
            isinstance(test.operand.comparators[1], ast.Constant) and
            type(test.operand.comparators[1].value) is int and
            isinstance(body, ast.Raise) and isinstance(body.exc, ast.Call) and
            isinstance(body.exc.func, ast.Name) and body.exc.func.id == 'ValueError' and
            len(body.exc.args) == 1 and isinstance(body.exc.args[0], ast.Constant) and
            isinstance(body.exc.args[0].value, str) and body.cause is None)


def comments(source):
    result = []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            result.append(token.string)
    return result


def compare_python(old, new, substitution, path='', resolver=None):
    counts = substitution.counts
    try:
        old_tree = ast.parse(old)
        new_tree, new_text, edition = strip_helper(new)
    except (SyntaxError, ValueError) as error:
        raise Differs('unparsed') from error
    externalized_anchors(old_tree, new_tree, path, resolver, counts)
    constants = module_constants(new_tree, substitution)
    new_tree = Render(substitution, constants).visit(new_tree)
    new_tree = Sizes(substitution.sizes(), counts).visit(new_tree)
    old_join, new_join = JoinLiterals(), JoinLiterals()
    old_dump = ast.dump(old_join.visit(old_tree), include_attributes=False)
    new_dump = ast.dump(new_join.visit(new_tree), include_attributes=False)
    if old_dump != new_dump:
        raise Differs('ast-differs')
    new_comments = []
    for comment in comments(new_text):
        if comment in REVIEWED_COMMENTS:
            bump(counts, 'reviewed-comments-added')
            continue
        new_comments.append(substitution.addresses(substitution.placeholders(comment)))
    if comments(old) != new_comments:
        raise Differs('comment-differs')
    bump(counts, 'literals-joined', new_join.joined)
    return edition


def compare_text(old, new, substitution, path='', resolver=None):
    lines = new.splitlines(keepends=True)
    kept = []
    for line in lines:
        if line.strip() in REVIEWED_COMMENTS and line.strip() not in old:
            bump(substitution.counts, 'reviewed-comments-added')
            continue
        kept.append(line)
    rendered = substitution.literal(''.join(kept), SHELL_PLACEHOLDER)
    if rendered != old:
        raise Differs('text-differs')
    return None


def variables_in(text, python):
    pattern = PLACEHOLDER if python else SHELL_PLACEHOLDER
    return sorted(set(pattern.findall(text)))


def check_pair(path, old_raw, new_raw, bindings, pins=None, resolver=None):
    record = {'path': path, 'base_sha256': sha(old_raw), 'head_sha256': sha(new_raw)}
    if old_raw == new_raw:
        record.update(verdict='identical')
        return record
    try:
        old, new = old_raw.decode('utf-8'), new_raw.decode('utf-8')
    except UnicodeError:
        record.update(verdict='differs', reason='binary')
        return record
    python = path.endswith('.py')
    record['method'] = 'python-ast-and-comments' if python else 'rendered-text'
    names = variables_in(new, python)
    # Trust-anchor variables are consumed only by the externalization rule.
    implicit = {n: ['\0unrendered-trust-anchor\0'] for n in names
                if python and (ANCHOR_PATH.fullmatch('${' + n + '}') or
                               ANCHOR_SHA.fullmatch('${' + n + '}') or
                               ANCHOR_BYTES.fullmatch('${' + n + '}'))
                and n not in bindings['variables']}
    variables = dict(bindings['variables'], **implicit)
    missing = [n for n in names if n not in variables]
    if missing:
        record.update(verdict='differs', reason='unbound-variable', variables=missing)
        return record
    choices = [list(enumerate(variables[n])) for n in names]
    total = 1
    for item in choices:
        total *= len(item)
    if total > MAX_COMBINATIONS:
        record.update(verdict='differs', reason='binding-combinations-exceeded')
        return record
    reasons = set()
    for combination in itertools.product(*choices):
        binding = {n: value for n, (_, value) in zip(names, combination)}
        counts = {}
        substitution = Substitution(binding, bindings['documentation'], pins, counts,
                                    bindings.get('fixtures'))
        try:
            edition = (compare_python if python else compare_text)(
                old, new, substitution, path, resolver)
        except Differs as error:
            reasons.add(str(error).split(':', 1)[0])
            continue
        record.update(verdict='scrub-equivalent', helper=edition, substitutions=counts,
                      binding_index={n: index for n, (index, _) in zip(names, combination)})
        if substitution.rebound:
            record['rebound_dependencies'] = sorted(pins[h][0] for h in substitution.rebound)
        return record
    # Report the furthest stage any candidate binding reached.
    record.update(verdict='differs',
                  reason=max(reasons, key=lambda r: (REASON_STAGE.get(r, 1), r))
                  if reasons else 'no-candidate')
    return record


def prove(blobs, bindings, resolver=None):
    """Fixed point: a dependency digest may be rebound only after that
    dependency itself is proven scrub-equivalent (or byte-identical)."""
    proven = []
    records = {}
    round_number = 0
    while True:
        round_number += 1
        pins = {sha(blobs[p][1]): (sha(blobs[p][0]), len(blobs[p][1]), len(blobs[p][0]))
                for p in proven}
        progress = False
        for path, (old, new) in sorted(blobs.items()):
            if path in proven:
                continue
            record = check_pair(path, old, new, bindings, pins, resolver)
            records[path] = record
            if record['verdict'] != 'differs':
                record['proof_round'] = round_number
                proven.append(path)
                progress = True
        if not progress:
            break
    return [records[p] for p in sorted(records)]


def git_blob(repo, rev, path):
    result = subprocess.run(['git', '-C', str(repo), 'cat-file', 'blob', rev + ':' + path],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
    if result.returncode or len(result.stdout) > MAX_BYTES:
        raise ValueError('blob_unavailable')
    return result.stdout


def rev_parse(repo, rev):
    return subprocess.run(['git', '-C', str(repo), 'rev-parse', '--verify', rev + '^{commit}'],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
                          timeout=30, text=True).stdout.strip()


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError('usage')


def main(argv=None):
    try:
        parser = SafeParser(description=__doc__)
        parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[2])
        parser.add_argument('--base', required=True)
        parser.add_argument('--head', required=True)
        parser.add_argument('--bindings-file', required=True)
        parser.add_argument('--paths-file', required=True)
        parser.add_argument('--output')
        args = parser.parse_args(argv)
        bindings = load_bindings(args.bindings_file)
        paths = [line.strip() for line in Path(args.paths_file).read_text().splitlines()
                 if line.strip() and not line.startswith('#')]
        if not paths or len(paths) != len(set(paths)):
            raise ValueError('paths')
        base, head = rev_parse(args.repo, args.base), rev_parse(args.repo, args.head)
        blobs = {p: (git_blob(args.repo, base, p), git_blob(args.repo, head, p))
                 for p in paths}
        def resolver(path):
            try:
                return git_blob(args.repo, base, path)
            except (ValueError, subprocess.SubprocessError):
                return None
        records = prove(blobs, bindings, resolver)
        verdicts = {}
        for record in records:
            verdicts[record['verdict']] = verdicts.get(record['verdict'], 0) + 1
        receipt = {'schema': SCHEMA, 'base': base, 'head': head,
                   'reviewed_helpers': sorted(REVIEWED_HELPERS),
                   'variables': sorted(bindings['variables']),
                   'documentation_addresses': len(bindings['documentation']),
                   'fixture_paths': len(bindings.get('fixtures', {})),
                   'verdicts': verdicts, 'files': records}
        data = json.dumps(receipt, indent=1, sort_keys=True) + '\n'
        if args.output:
            Path(args.output).write_text(data)
        print(json.dumps({'gate': 'scrub-equivalence', 'base': base, 'head': head,
                          'files': len(records), 'verdicts': verdicts}, sort_keys=True))
        return int(any(r['verdict'] == 'differs' for r in records))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, UnicodeError,
            subprocess.SubprocessError):
        print('{"gate":"scrub-equivalence","error":"invalid-or-unreadable-input"}')
        return 2


if __name__ == '__main__':
    sys.exit(main())
