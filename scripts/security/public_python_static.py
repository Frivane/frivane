"""Build-time AST closure of static Python test imports, never candidate code.

No inference for runpy/importlib/exec or sys.path mutation. This is module
presence, not runtime search-path executability. Conventional roots take
precedence; a unique tree suffix can establish presence elsewhere. Ambiguous
suffixes refuse. Namespace packages and initializers are included in closure.
"""
import ast
import importlib.util
from pathlib import PurePosixPath
import sys

STANDARD = frozenset(sys.stdlib_module_names) | frozenset(sys.builtin_module_names)
SEARCH_ROOTS = ('', 'scripts', 'scripts/lib', 'scripts/tests', 'scripts/security', 'scripts/qa')


def module_names(tree, include_import=lambda node: True):
    names, pending = set(), list(tree.body)
    while pending:
        node = pending.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if include_import(node):
                names.update(a.asname or a.name.split('.')[0] for a in node.names)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        if not isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            pending.extend(ast.iter_child_nodes(node))
    return names


def is_test(path):
    name = PurePosixPath(path).name
    return name.endswith('.py') and (name.startswith(('test_', 'test-')) or name.endswith('_test.py'))


class StaticImports:
    def __init__(self, files):
        self.files = {p: value for p, value in files.items() if p.endswith('.py')}
        self.dirs = {str(parent) for p in self.files for parent in PurePosixPath(p).parents}
        self.parsed, self.findings, self.seen = {}, set(), set()

    def parse(self, path):
        if path not in self.parsed:
            try:
                tree = ast.parse(self.files[path], filename=path)
                imports = []
                for node in ast.walk(tree):
                    if isinstance(node, (ast.Import, ast.ImportFrom)):
                        imports.append(node)
                self.parsed[path] = imports, module_names(tree), tree
            except (SyntaxError, UnicodeError, ValueError):
                self.parsed[path] = None
        return self.parsed[path]

    def locate(self, stem):
        for path in (stem + '.py', stem + '/__init__.py'):
            if path in self.files:
                return path
        return stem + '/' if stem in self.dirs else None

    def resolve(self, module, caller, level=0):
        if level:
            parent = PurePosixPath(caller).parent
            for _ in range(level - 1):
                if str(parent) == '.':
                    return None
                parent = parent.parent
            roots = [str(parent)]
        else:
            roots = [str(PurePosixPath(caller).parent), *SEARCH_ROOTS]
        for root in dict.fromkeys(roots):
            stem = '/'.join(x for x in (root if root != '.' else '', module.replace('.', '/')) if x)
            found = self.locate(stem)
            if found:
                return found
        if not level and module.split('.')[0] in STANDARD:
            if '.' not in module:
                return '<stdlib>'
            try:
                return '<stdlib>' if importlib.util.find_spec(module) else None
            except (ImportError, AttributeError, ValueError):
                return None
        if not level:
            suffix = module.replace('.', '/')
            matches = {p for p in self.files if p.endswith('/' + suffix + '.py')
                       or p.endswith('/' + suffix + '/__init__.py')}
            if len(matches) == 1:
                return matches.pop()
        return None

    def visit(self, entry, path):
        if path == '<stdlib>' or (entry, path) in self.seen:
            return
        self.seen.add((entry, path))
        # Importing any child first executes each present package initializer.
        for parent in PurePosixPath(path.rstrip('/')).parents:
            init = str(parent / '__init__.py')
            if init in self.files and init != path:
                self.visit(entry, init)
        if path.endswith('/'):
            return
        parsed = self.parse(path)
        if parsed is None:
            self.findings.add((entry, path, 0, 'python-syntax', ''))
            return
        for node in parsed[0]:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.require(entry, path, node, alias.name)
            else:
                self.from_import(entry, path, node)

    def require(self, entry, caller, node, module, level=0):
        target = self.resolve(module, caller, level)
        if target is None:
            self.findings.add((entry, caller, node.lineno, 'missing-import', '.' * level + module))
        else:
            self.visit(entry, target)
        return target

    def from_import(self, entry, caller, node):
        target = self.require(entry, caller, node, node.module or '', node.level)
        if target is None or target == '<stdlib>':
            return
        if not target.endswith(('/__init__.py', '/')):
            return  # A symbol import from a present module, not a module target.
        stem = target.removesuffix('__init__.py').rstrip('/')
        names = set() if target.endswith('/') else self.parse(target)
        if names and target == caller:
            def not_self_import(item):
                return isinstance(item, ast.Import) or self.resolve(item.module or '', caller, item.level) != caller
            names = module_names(names[2], not_self_import)
        else:
            names = names[1] if names else set()
        for alias in node.names:
            if alias.name == '*':
                continue
            child = self.locate(stem + '/' + alias.name)
            if child:
                self.visit(entry, child)
            elif alias.name not in names:
                dependency = '.' * node.level + '.'.join(filter(None, (node.module, alias.name)))
                self.findings.add((entry, caller, node.lineno, 'missing-import', dependency))


def check(files):
    """Return paths/import names only; the exporter redacts every report field."""
    checker = StaticImports(files)
    for path in sorted(checker.files):
        if is_test(path):
            checker.visit(path, path)
    return [dict(test=t, source=p, line=n, reason=r, dependency=d)
            for t, p, n, r, d in sorted(checker.findings)]
