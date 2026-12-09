"""Artifacts Gradle resolves onto the APK runtime classpath: an exact pinned roster.

The flat Compose files in app/libs are checked by stage-compose-libs.py. What
Gradle itself resolves (the forced kotlin-stdlib and whatever it brings, such
as org.jetbrains:annotations) is listed here in the same schema. A resolved
artifact that is not pinned, or a pinned one Gradle did not resolve, refuses
the build, so a transitive dependency cannot reach the APK unnamed.
"""
import importlib.util
from pathlib import Path

ROSTER = Path(__file__).resolve().parents[1] / 'gradle-runtime-dependencies.json'
_spec = importlib.util.spec_from_file_location('android_locked_dependencies',
                                               Path(__file__).with_name('stage-compose-libs.py'))
DEPS = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(DEPS)


def load(path=ROSTER):
    return DEPS.load_lock(path)


def parse(values):
    """`group:name:version=/path` per resolved artifact, as build.gradle.kts passes them."""
    resolved = {}
    for value in values:
        coordinate, separator, path = value.partition('=')
        if not separator or not path: raise ValueError('invalid --runtime value')
        if coordinate in resolved: raise ValueError('duplicate --runtime coordinate: ' + coordinate)
        resolved[coordinate] = Path(path)
    return resolved


def checked(resolved, rows):
    """Return (coordinate, file, bytes) for exactly the pinned rows, else refuse."""
    pinned = {row['coordinate']: row for row in rows}
    missing = sorted(set(pinned) - set(resolved)); unpinned = sorted(set(resolved) - set(pinned))
    if missing or unpinned:
        raise ValueError('Gradle runtime roster mismatch: missing %s, unpinned %s' % (missing, unpinned))
    result = []
    for coordinate in sorted(pinned):
        row, path = pinned[coordinate], Path(resolved[coordinate])
        if path.name != row['file']: raise ValueError('Gradle runtime file mismatch: ' + coordinate)
        result.append((coordinate, row['file'], DEPS.checked_bytes(path, row)))
    return result
