#!/usr/bin/env python3
"""Validate native inputs and stage licenses for opt-in Linux SFU packages.

This build helper never installs software or grants media qualification.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "sfu_native_inputs", ROOT / "scripts/qa/linux-sfu-native-preflight.py")
NATIVE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NATIVE)


def required_path(environment, name):
    value = environment.get(name, "")
    path = Path(value)
    if not value or not path.is_absolute():
        raise ValueError("SFU build input requires an absolute path: " + name)
    return path


def native_inputs(arch, environment):
    arch = "aarch64" if arch == "arm64" else arch
    expected_profile = {"x86_64": "linux-x86_64", "aarch64": "linux-arm64"}.get(arch)
    if expected_profile is None:
        raise ValueError("SFU package architecture is unsupported")
    for name in ("VPX_LIB_DIR", "VPX_INCLUDE_DIR", "VPX_DYNAMIC"):
        if name in environment:
            raise ValueError("SFU native override is forbidden: " + name)
    if environment.get("VPX_STATIC", "1") != "1":
        raise ValueError("SFU requires static libvpx")
    execution = required_path(environment, "AEGIS_SFU_NATIVE_EXECUTION")
    receipt = required_path(environment, "AEGIS_SFU_NATIVE_RECEIPT")
    notices = required_path(environment, "AEGIS_SFU_NOTICES")
    NATIVE.static_build_environment(execution, environment)
    checked = NATIVE.verify_native(
        receipt, environment.get("AEGIS_SFU_NATIVE_RECEIPT_SHA256", ""), execution, arch)
    receipt_bytes = receipt.read_bytes()
    if hashlib.sha256(receipt_bytes).hexdigest() != checked["receipt_sha256"]:
        raise ValueError("SFU native receipt changed during preflight")
    report = json.loads(receipt_bytes)
    if report.get("profile") != expected_profile:
        raise ValueError("SFU native receipt lacks the exact architecture profile")
    recipe = ROOT / "scripts/qa/sfu-libvpx-native-r1.py"
    if report.get("recipe_sha256") != hashlib.sha256(recipe.read_bytes()).hexdigest():
        raise ValueError("SFU native receipt differs from the pinned recipe")
    pinned_license = ROOT / "tools/macos/aegis-network-extension/legal/LICENSE-LIBVPX"
    if checked["license_sha256"] != hashlib.sha256(pinned_license.read_bytes()).hexdigest():
        raise ValueError("SFU native license differs from the pinned source")
    patents = NATIVE.custody(execution / "source/PATENTS")
    pinned_patents = ROOT / "packaging/licenses/libvpx/PATENTS"
    if patents.stat().st_size > NATIVE.MAX_LICENSE_BYTES:
        raise ValueError("SFU native patent text is oversized")
    if patents.read_bytes() != pinned_patents.read_bytes():
        raise ValueError("SFU native patent text differs from the pinned source")
    NATIVE.custody(notices)
    if notices.stat().st_size > NATIVE.MAX_NOTICES_BYTES:
        raise ValueError("SFU notices are oversized")
    subprocess.run(
        [sys.executable, "-I", "-B", str(ROOT / "scripts/generate-third-party-notices.py"),
         "--private-linux-sfu", "--check", "--output", str(notices)],
        cwd=ROOT, check=True, timeout=600, stdout=subprocess.DEVNULL)
    # Reuse the existing complete Linux profile and native LICENSE check.
    with tempfile.TemporaryDirectory(prefix="aegis-sfu-notices-") as temporary:
        stage = Path(temporary)
        doc = stage / "usr/share/doc/aegis"
        (doc / "third-party/libvpx").mkdir(parents=True)
        shutil.copyfile(execution / "source/LICENSE", doc / "third-party/libvpx/LICENSE")
        shutil.copyfile(notices, doc / "THIRD-PARTY-NOTICES")
        NATIVE.verify_package_notices(stage, checked["license_sha256"])
    checked["staged_inputs"] = {
        "LICENSE": checked["license_sha256"],
        "PATENTS": hashlib.sha256(pinned_patents.read_bytes()).hexdigest(),
        "SYMBOLS": report["logs"]["symbols.stdout"]["sha256"],
        "native-receipt.json": checked["receipt_sha256"],
        "THIRD-PARTY-NOTICES": hashlib.sha256(notices.read_bytes()).hexdigest(),
    }
    return arch, execution, receipt, notices, checked


def stage_inputs(arch, execution, receipt, notices, checked, doc, client, server):
    for binary in (client, server):
        NATIVE.verify_elf(binary, arch)
    doc = NATIVE.custody(doc, directory=True)
    destination = doc / "third-party/libvpx"
    destination.mkdir(parents=True, exist_ok=False)
    for source, name in (
        (execution / "source/LICENSE", "LICENSE"),
        (execution / "source/PATENTS", "PATENTS"),
        (execution / "logs/symbols.stdout", "SYMBOLS"),
        (receipt, "native-receipt.json"),
    ):
        shutil.copyfile(source, destination / name)
        (destination / name).chmod(0o644)
        if hashlib.sha256((destination / name).read_bytes()).hexdigest() != checked["staged_inputs"][name]:
            raise ValueError("SFU native input changed while staging")
    shutil.copyfile(notices, doc / "THIRD-PARTY-NOTICES")
    (doc / "THIRD-PARTY-NOTICES").chmod(0o644)
    if hashlib.sha256((doc / "THIRD-PARTY-NOTICES").read_bytes()).hexdigest() != checked["staged_inputs"]["THIRD-PARTY-NOTICES"]:
        raise ValueError("SFU notices changed while staging")
    inventory = {
        "schema": "aegis_sfu_package_native_inputs_v1",
        "native": checked,
        "files": {file.name: hashlib.sha256(file.read_bytes()).hexdigest()
                  for file in sorted(destination.iterdir())},
        "binaries": {name: hashlib.sha256(file.read_bytes()).hexdigest()
                     for name, file in (("client", client), ("server", server))},
        "media_qualified": False,
        "installed_acceptance": False,
    }
    (destination / "inventory.json").write_text(
        json.dumps(inventory, sort_keys=True, indent=2) + "\n")
    with (doc / "THIRD-PARTY-NOTICES").open("a") as output:
        output.write("\nNATIVE LIBVPX 1.17.0 (STATIC)\n"
                     "License and patent texts from the pinned source archive: "
                     "third-party/libvpx/LICENSE and PATENTS.\n"
                     "Native symbols and artifact digests: third-party/libvpx/"
                     "SYMBOLS and inventory.json.\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("preflight", "stage"))
    parser.add_argument("--arch", required=True)
    parser.add_argument("--doc-dir", type=Path)
    parser.add_argument("--client", type=Path)
    parser.add_argument("--server", type=Path)
    args = parser.parse_args()
    inputs = native_inputs(args.arch, os.environ)
    if args.phase == "stage":
        if not all((args.doc_dir, args.client, args.server)):
            parser.error("stage requires doc-dir, client and server")
        stage_inputs(*inputs, args.doc_dir, args.client, args.server)
    elif any((args.doc_dir, args.client, args.server)):
        parser.error("preflight does not take staging paths")


if __name__ == "__main__":
    main()
