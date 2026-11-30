"""Fail-closed offline source-manifest/lock coverage, without Cargo metadata.

Conservative superset: all source Cargo.toml, not just explicitly named members.
Generated trees are not source; explicitly referenced members/path dependencies
inside them are still checked. No implicit addition/refresh of any binding.
"""
import os
from pathlib import Path
import time
import tomllib

# Reviewed path -> nonempty rationale. No generic prefix/glob exemptions.
SOURCE_BINDING_EXCEPTIONS = {}
GENERATED = {'.git', 'target', 'node_modules', '.venv', '__pycache__'}


def plain(root, path):
    relative = path.relative_to(root)
    if '..' in relative.parts:
        raise ValueError('notice source metadata escapes root')
    for candidate in (path, *path.parents):
        if candidate == root:
            break
        if candidate.is_symlink():
            raise ValueError('notice source metadata alias rejected')
    if not path.is_file():
        raise ValueError('notice source member manifest missing')
    return relative.as_posix()


def source_files(root):
    pending, result, count, end = [root], set(), 0, time.monotonic() + 20
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                count += 1
                if count > 250000 or time.monotonic() > end:
                    raise ValueError('notice source coverage scan bound')
                if entry.name in GENERATED:
                    continue
                if entry.is_dir(follow_symlinks=False):
                    pending.append(Path(entry.path))
                elif entry.name in ('Cargo.toml', 'Cargo.lock'):
                    result.add(plain(root, Path(entry.path)))
    return result


def dependency_paths(document):
    tables = [document, document.get('workspace', {})]
    tables.extend(document.get('target', {}).values())
    for table in tables:
        for key in ('dependencies', 'dev-dependencies', 'build-dependencies'):
            for item in table.get(key, {}).values():
                if isinstance(item, dict) and 'path' in item:
                    yield item['path']
    for table in document.get('patch', {}).values():
        for item in table.values():
            if isinstance(item, dict) and 'path' in item:
                yield item['path']


def required_inputs(root, read):
    root = root.absolute()
    required = source_files(root)
    pending = [name for name in required if name.endswith('Cargo.toml')]
    visited = set()
    while pending:
        relative = pending.pop()
        if relative in visited:
            continue
        visited.add(relative)
        if len(visited) > 10000:
            raise ValueError('notice workspace coverage bound')
        manifest = root / relative
        document = tomllib.loads(read(manifest).decode('utf-8'))
        selected = []
        for pattern in document.get('workspace', {}).get('members', []):
            if (not isinstance(pattern, str) or Path(pattern).is_absolute() or
                    '..' in Path(pattern).parts or '**' in pattern):
                raise ValueError('notice source workspace member path rejected')
            matches = []
            end = time.monotonic() + 20
            for path in manifest.parent.glob(pattern):
                if len(matches) >= 10000 or time.monotonic() > end:
                    raise ValueError('notice workspace glob bound')
                matches.append(path)
            if not matches:
                raise ValueError('notice source workspace member missing')
            selected.extend(path / 'Cargo.toml' for path in matches)
        for path in dependency_paths(document):
            target = Path(os.path.abspath(manifest.parent / path)) / 'Cargo.toml'
            if not target.is_relative_to(root):
                raise ValueError('notice source path dependency escapes root')
            if target.exists():
                selected.append(target)
        for target in selected:
            name = plain(root, target)
            if name not in required:
                required.add(name)
                pending.append(name)
            lock = target.with_name('Cargo.lock')
            if lock.exists() or lock.is_symlink():
                required.add(plain(root, lock))
    return required


def check(root, bindings, read):
    required = required_inputs(root, read)
    exceptions = SOURCE_BINDING_EXCEPTIONS
    for path, reason in exceptions.items():
        if (path not in required or path in bindings or not isinstance(reason, str) or
                not reason.strip() or len(reason) > 512):
            raise ValueError('notice source binding exception invalid or stale')
    missing = sorted(required - set(bindings) - set(exceptions))
    if missing:
        raise ValueError('notice scope source bindings incomplete: ' + ', '.join(missing))
    return required
