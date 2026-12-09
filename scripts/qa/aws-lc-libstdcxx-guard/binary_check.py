#!/usr/bin/env python3
"""Обязательная CI/QA проверка SSL-объектов фактической сборки path aws-lc-sys.

Без аргументов компонует клиента с chrome-like-tls и читает Cargo JSON. --cargo-messages
проверяет выход уже выполненной сборки. Пустая/неполная опись и отказ nm — RED.
Нужен nm с -u (GNU, Apple или LLVM); Windows использует llvm-nm.
"""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
PACKAGE = ROOT / "third_party/aws-lc-sys"
# Itanium ABI, Darwin's extra underscore, demangled names and MSVC runtime.
FORBIDDEN = re.compile(
    r"__cxa_|__gxx_|__gcc_personality|_Unwind_|__aeabi_atexit|__emutls_|"
    r"_Z(?:n[aw]|d[al]|St|N[KVr]*S[tabsiod]|TI|TS|TVN10__cxxabiv1)|"
    r"\bstd::|\boperator\s+(?:new|delete)\b|"
    r"\?\?(?:[23]|_[UV])@|@std@@|_CxxThrowException|__CxxFrameHandler|_Init_thread_|__std_"
)


def nm_tool():
    for name in ("llvm-nm", "nm"):
        found = shutil.which(name)
        if found:
            return found
    llvm = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "LLVM/bin/llvm-nm.exe"
    if llvm.is_file():
        return str(llvm)
    raise ValueError("nm/llvm-nm отсутствует: бинарная проверка не исполнена")


def output_dirs(messages):
    outputs = set()
    for line in messages.read_text().splitlines():
        item = json.loads(line)
        if item.get("reason") != "build-script-executed":
            continue
        package = item.get("package_id", "")
        # Registry aws-lc-sys (another version in the graph) is not this fork.
        if package.startswith("path+") and "/third_party/aws-lc-sys#" in package.replace("\\", "/"):
            outputs.add(Path(item["out_dir"]).resolve())
    if not outputs:
        raise ValueError("Cargo JSON не содержит build output path aws-lc-sys")
    return sorted(outputs)


def expected_sources():
    cmake = (PACKAGE / "aws-lc/ssl/CMakeLists.txt").read_text()
    library = cmake.split("add_library(", 1)[1].split(")", 1)[0]
    names = re.findall(r"\b[\w]+\.(?:cc|c)\b", library)
    if not names or len(set(names)) != len(names):
        raise ValueError("не удалось получить полную опись SSL из CMakeLists.txt")
    return Counter(names)


def inspect_outputs(outputs, nm):
    forbidden = []
    total = 0
    expected = expected_sources()
    for root in outputs:
        objects = [p for p in sorted(root.rglob("*"))
                   if p.suffix in {".o", ".obj"} and
                   ("/ssl/" in p.as_posix() or "ssl.dir/" in p.as_posix())]
        actual = Counter(p.name.rsplit(".", 1)[0] for p in objects)
        if actual != expected:
            raise ValueError(f"неполная опись SSL: missing={expected - actual}, extra={actual - expected}")
        for path in objects:
            result = subprocess.run([nm, "-u", str(path)], capture_output=True, text=True, check=True)
            if result.stderr.strip():
                raise ValueError("nm сообщил диагностику: " + result.stderr.strip())
            print("OBJECT", path.relative_to(root), "sha256=" + hashlib.sha256(path.read_bytes()).hexdigest())
            print(result.stdout, end="")
            forbidden.extend((str(path.relative_to(root)), line)
                             for line in result.stdout.splitlines() if FORBIDDEN.search(line))
        total += len(objects)
    for path, symbol in forbidden:
        print("FORBIDDEN", path, symbol)
    print(f"SSL objects: {total}; forbidden runtime references: {len(forbidden)}")
    return int(bool(forbidden))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo-messages", type=Path)
    parser.add_argument("--nm", default=None)
    args = parser.parse_args()
    try:
        nm = args.nm or nm_tool()
        if args.cargo_messages:
            return inspect_outputs(output_dirs(args.cargo_messages), nm)
        with tempfile.TemporaryDirectory(prefix="aws-lc-runtime-") as temporary:
            messages = Path(temporary) / "build.jsonl"
            with messages.open("w") as output:
                result = subprocess.run([
                    "cargo", "build", "--locked", "-p", "aegis-client", "--no-default-features",
                    "--features", "chrome-like-tls", "--bin", "aegis-client", "--message-format=json"], cwd=ROOT, stdout=output, check=False)
            if result.returncode:
                print(messages.read_text())
                return result.returncode
            return inspect_outputs(output_dirs(messages), nm)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print("Бинарная проверка SSL: RED:", error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
