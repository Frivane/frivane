#!/usr/bin/env python3
"""Bind the RUSTSEC-2026-0543 (chrono unmaintained) audit exception.

The advisory is informational (`unmaintained`, no patched version, no known
vulnerability). AEGIS retains chrono 0.4.45 in Cargo.lock only because
russh-util 0.52.0 declares it for `cfg(target_arch = "wasm32")`, a target
AEGIS never builds. The exception stays valid only while every fact below
holds; any change forces a new review or removal of the exception:

* the policy's advisories table is exactly the ignore key and the three
  reviewed advisory IDs (no informational_warnings, severity_threshold, or
  other key);
* the root Cargo.lock has one row for chrono 0.4.45, one for russh-util
  0.52.0 and one for russh 0.65.1, with the pinned crates.io source and
  checksum, and chrono is reached only from russh-util <- russh <-
  aegis-provision <- aegis-android-jni and aegis-winctl;
* no other tracked Cargo.lock contains chrono or russh-util;
* manifests do not name chrono except the hyphenated dev-dependencies of
  rtc-ice, rtc-dtls and webrtc-util; underscore tables, workspace
  dependencies and patch tables are included;
* the review date has not passed.

The cargo-tree proof (chrono absent from the eleven workspace targets and
two macOS extension targets named below) is in
test-cargo-audit-policy-contract.sh because it needs Cargo.
aarch64-unknown-linux-musl and aarch64-apple-ios are not in that proof.
"""
import datetime
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ADVISORY = "RUSTSEC-2026-0543"
IGNORES = ["RUSTSEC-2026-0173", "RUSTSEC-2023-0071", ADVISORY]
REVIEW_BY = datetime.date(2027, 2, 17)
VERSIONS = {"chrono": {"0.4.45"}, "russh-util": {"0.52.0"}, "russh": {"0.65.1"}}
CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
PINS = {
    "chrono": {
        "source": CRATES_IO,
        "checksum": "1aa79e62e7697b8e29b513a68abacf485adcd1fe8284a4316c5ae868e6633327",
    },
    "russh-util": {
        "source": CRATES_IO,
        "checksum": "668424a5dde0bcb45b55ba7de8476b93831b4aa2fa6947e145f3b053e22c60b6",
    },
    "russh": {
        "source": CRATES_IO,
        "checksum": "94be3d86c71b9ed220a675c405e35c7a02565a009bf8da2e9cc13a700320a5c5",
    },
}
EXPOSURE = {"chrono": ["russh-util"], "russh-util": ["russh"],
            "russh": ["aegis-provision"],
            "aegis-provision": ["aegis-android-jni", "aegis-winctl"],
            "aegis-android-jni": [], "aegis-winctl": []}
FOREIGN = ("chrono", "russh-util")
DEV_ONLY = {"third_party/rtc-ice/Cargo.toml", "third_party/rtc-dtls/Cargo.toml",
            "third_party/webrtc-util/Cargo.toml"}
DEP_TABLES = ("dependencies", "build-dependencies", "dev-dependencies")
# Eleven workspace graphs and two macOS extension graphs. The two names
# below are outside the loop on purpose: aarch64-unknown-linux-musl has no
# build script, and aarch64-apple-ios is not built by CI or a script here.
WORKSPACE_TREE_TARGETS = (
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "aarch64-linux-android",
    "armv7-linux-androideabi",
    "x86_64-linux-android",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "x86_64-unknown-linux-musl",
    "armv7-unknown-linux-gnueabihf",
)
EXTENSION_TREE_TARGETS = ("x86_64-apple-darwin", "aarch64-apple-darwin")
GIT_SOURCE = "git+https://example.invalid/russh#0000000"


def policy_violation(policy, today):
    advisories = policy.get("advisories")
    if advisories != {"ignore": IGNORES}:
        return (f"{ADVISORY}: advisories table {advisories!r}, "
                f"expected only ignore = {IGNORES}")
    if today > REVIEW_BY:
        return f"{ADVISORY}: exception review date {REVIEW_BY} passed; re-review or remove chrono"
    return None


def lock_violation(packages, other_locks):
    versions, dependents = {}, {}
    for package in packages:
        versions.setdefault(package["name"], set()).add(package["version"])
        for dep in package.get("dependencies", []):
            dependents.setdefault(dep.split()[0], set()).add(package["name"])
    if "chrono" not in versions:
        return f"{ADVISORY}: chrono left Cargo.lock; remove the stale ignore"
    for name, expected in VERSIONS.items():
        if versions.get(name, set()) != expected:
            return f"{ADVISORY}: {name} versions {sorted(versions.get(name, set()))}, expected {sorted(expected)}"
    for name, pin in PINS.items():
        rows = [package for package in packages if package["name"] == name]
        if len(rows) != 1:
            return f"{ADVISORY}: {name} package rows {len(rows)}, expected 1"
        for field in ("source", "checksum"):
            actual = rows[0].get(field)
            if actual != pin[field]:
                return f"{ADVISORY}: {name} {field} {actual!r}, expected {pin[field]!r}"
    for name, expected in EXPOSURE.items():
        actual = sorted(dependents.get(name, set()))
        if actual != expected:
            return f"{ADVISORY}: {name} dependents {actual}, expected {expected}"
    for lock, lock_packages in sorted(other_locks.items()):
        found = sorted({p["name"] for p in lock_packages if p["name"] in FOREIGN})
        if found:
            return f"{ADVISORY}: {found} entered {lock}"
    return None


def names_chrono(table):
    return isinstance(table, dict) and any(
        key == "chrono" or (isinstance(spec, dict) and spec.get("package") == "chrono")
        for key, spec in table.items())


def manifest_violation(manifests):
    tables = DEP_TABLES + ("build_dependencies", "dev_dependencies")
    for path, manifest in sorted(manifests.items()):
        if not isinstance(manifest, dict):
            return f"{ADVISORY}: {path} manifest is not a table"
        scopes = [manifest]
        target = manifest.get("target", {})
        if isinstance(target, dict):
            scopes.extend(scope for scope in target.values() if isinstance(scope, dict))
        for scope in scopes:
            for table in tables:
                if not names_chrono(scope.get(table)):
                    continue
                admitted = path in DEV_ONLY and table == "dev-dependencies" and scope is manifest
                if not admitted:
                    return f"{ADVISORY}: {path} declares chrono in {table}"
        workspace = manifest.get("workspace")
        if isinstance(workspace, dict):
            for table in tables:
                if names_chrono(workspace.get(table)):
                    return f"{ADVISORY}: {path} declares chrono in workspace.{table}"
        patch = manifest.get("patch")
        if isinstance(patch, dict):
            for registry, table in patch.items():
                if names_chrono(table):
                    return f"{ADVISORY}: {path} patch.{registry} names chrono"
        if "chrono" in str(manifest.get("features", {})):
            return f"{ADVISORY}: {path} feature names chrono"
    return None


def cargo_tree_target_lists(script):
    lists = []
    for match in re.finditer(r"for target in\b(.*?)\bdo\b", script, re.S):
        body = match.group(1).replace("\\\n", "\n")
        tokens = [token.strip(";\\") for token in body.split() if token.strip(";\\")]
        lists.append(tokens)
    return lists


def contract_violation(root):
    script = (root / "scripts/test-cargo-audit-policy-contract.sh").read_text()
    found = cargo_tree_target_lists(script)
    expected = [list(WORKSPACE_TREE_TARGETS), list(EXTENSION_TREE_TARGETS)]
    if found != expected:
        return f"{ADVISORY}: cargo tree target loops {found}, expected {expected}"
    return None


def tracked(root, pattern):
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--", pattern],
                         capture_output=True, check=True).stdout
    return [name for name in out.decode().split("\0") if name]


def load(root):
    policy = tomllib.loads((root / "scripts/security/cargo-audit.toml").read_text())
    packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
    other = {lock: tomllib.loads((root / lock).read_text()).get("package", [])
             for lock in tracked(root, "*Cargo.lock") if lock != "Cargo.lock"}
    manifests = {path: tomllib.loads((root / path).read_text())
                 for path in tracked(root, "*Cargo.toml")}
    return policy, packages, other, manifests


def check(policy, packages, other, manifests, today):
    return (policy_violation(policy, today) or lock_violation(packages, other)
            or manifest_violation(manifests))


def fixtures(policy, packages, other, manifests, today):
    def lock_rows():
        return [dict(p, dependencies=list(p.get("dependencies", []))) for p in packages]

    def lock_with(change):
        rows = lock_rows()
        change(rows)
        return policy, rows, other, manifests, today

    def row(rows, name):
        return next(p for p in rows if p["name"] == name)

    def manifests_with(path, text):
        return policy, packages, other, dict(manifests, **{path: tomllib.loads(text)}), today

    def policy_with(ignores):
        return dict(policy, advisories={"ignore": ignores}), packages, other, manifests, today

    chrono = row(packages, "chrono")
    rtc_ice = "third_party/rtc-ice/Cargo.toml"
    cases = {
        "chrono other version": lock_with(lambda r: row(r, "chrono").update(version="0.4.46")),
        "second chrono version": lock_with(lambda r: r.append(dict(chrono, version="0.4.44"))),
        "chrono gains a new dependent": lock_with(
            lambda r: row(r, "aegis-core")["dependencies"].append("chrono")),
        "chrono removed from Cargo.lock": lock_with(lambda r: r.remove(row(r, "chrono"))),
        "russh-util other version": lock_with(lambda r: row(r, "russh-util").update(version="0.53.0")),
        "russh-util gains a new dependent": lock_with(
            lambda r: row(r, "aegis-client")["dependencies"].append("russh-util")),
        "russh upgraded": lock_with(lambda r: row(r, "russh").update(version="0.65.2")),
        "chrono enters another lockfile": (policy, packages, dict(
            other, **{"tools/macos/aegis-network-extension/Cargo.lock": [chrono]}), manifests, today),
        "russh-util enters another lockfile": (policy, packages, dict(
            other, **{"third_party/h2/Cargo.lock": [row(packages, "russh-util")]}), manifests, today),
        "first-party manifest names chrono": manifests_with(
            "aegis-client/Cargo.toml", '[dependencies]\nchrono = "0.4"\n'),
        "renamed chrono dependency": manifests_with(
            "aegis-core/Cargo.toml", '[dependencies]\ntime2 = { package = "chrono", version = "0.4" }\n'),
        "vendored chrono becomes a normal dependency": manifests_with(
            rtc_ice, '[dependencies]\nchrono = "0.4.45"\n'),
        "vendored chrono behind a target table": manifests_with(
            rtc_ice, '[target."cfg(unix)".dev-dependencies]\nchrono = "0.4.45"\n'),
        "ignore without the binding": policy_with(IGNORES[:2]),
        "extra unbound ignore": policy_with(IGNORES + ["RUSTSEC-2099-0001"]),
        "review date passed": (policy, packages, other, manifests,
                               REVIEW_BY + datetime.timedelta(days=1)),
    }
    cases.update(hardening_fixtures(
        policy, packages, other, manifests, today, lock_with, manifests_with))
    return cases


def hardening_fixtures(policy, packages, other, manifests, today, lock_with, manifests_with):
    """Negative cases for source, checksum, underscore tables and advisories keys."""

    def policy_extra(extra):
        advisories = {"ignore": list(IGNORES)}
        advisories.update(extra)
        return dict(policy, advisories=advisories), packages, other, manifests, today

    bad_sum = "0" * 64
    return {
        "chrono source replaced": lock_with(lambda r: next(
            p for p in r if p["name"] == "chrono").update(source=GIT_SOURCE)),
        "russh-util source replaced": lock_with(lambda r: next(
            p for p in r if p["name"] == "russh-util").update(source=GIT_SOURCE)),
        "russh source replaced": lock_with(lambda r: next(
            p for p in r if p["name"] == "russh").update(source=GIT_SOURCE)),
        "chrono checksum replaced": lock_with(lambda r: next(
            p for p in r if p["name"] == "chrono").update(checksum=bad_sum)),
        "russh-util checksum replaced": lock_with(lambda r: next(
            p for p in r if p["name"] == "russh-util").update(checksum=bad_sum)),
        "russh checksum replaced": lock_with(lambda r: next(
            p for p in r if p["name"] == "russh").update(checksum=bad_sum)),
        "underscore build_dependencies": manifests_with(
            "aegis-core/Cargo.toml", '[build_dependencies]\nchrono = "0.4"\n'),
        "underscore dev_dependencies": manifests_with(
            "aegis-client/Cargo.toml", '[dev_dependencies]\nchrono = "0.4"\n'),
        "workspace.dependencies names chrono": manifests_with(
            "Cargo.toml", '[workspace.dependencies]\nchrono = "0.4.45"\n'),
        "patch.crates-io names chrono": manifests_with(
            "Cargo.toml", '[patch.crates-io]\nchrono = { path = "third_party/chrono" }\n'),
        "vendored underscore dev_dependencies": manifests_with(
            "third_party/webrtc-util/Cargo.toml", '[dev_dependencies]\nchrono = "0.4.45"\n'),
        "target underscore build_dependencies": manifests_with(
            "aegis-client/Cargo.toml",
            "[target.'cfg(target_arch = \"wasm32\")'.build_dependencies]\nchrono = \"0.4\"\n"),
        "informational_warnings emptied": policy_extra({"informational_warnings": []}),
        "severity_threshold critical": policy_extra({"severity_threshold": "critical"}),
        "advisories key outside the allowed set": policy_extra({"vulnerability": "allow"}),
    }


def main(argv):
    root = Path(argv[1])
    today = datetime.datetime.now(datetime.timezone.utc).date()
    facts = load(root)
    errors = []
    live = check(*facts, today)
    if live:
        errors.append(live)
    loop = contract_violation(root)
    if loop:
        errors.append(loop)
    cases = fixtures(*facts, today)
    for label, case in cases.items():
        if check(*case) is None:
            errors.append(f"{ADVISORY} contract fixture not refused: {label}")
    if errors:
        sys.exit("\n".join(errors))
    print(f"{ADVISORY} exposure binding: PASS ({len(cases)}/{len(cases)} fixtures refused)")


if __name__ == "__main__":
    main(sys.argv)
