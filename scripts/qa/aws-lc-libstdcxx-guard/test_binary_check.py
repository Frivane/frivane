#!/usr/bin/env python3
"""Реальная объектная подмена обязана сделать бинарный шаг красным."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import binary_check


class BinaryCheckTests(unittest.TestCase):
    def test_runtime_symbol_families(self):
        for symbol in ("___cxa_guard_acquire", "__cxa_atexit", "_Znwm", "__ZdlPv",
                       "_ZNSt3__16vector", "_ZSt20__throw_length_errorPKc", "std::vector<int>",
                       "operator new(unsigned long)", "__gxx_personality_v0", "__CxxFrameHandler3",
                       "?what@exception@std@@UEBAPEBDXZ", "__aeabi_atexit", "__emutls_get_address",
                       "_ZNSsC1Ev", "_ZNKSs4sizeEv", "_ZNSbIcE6appendEv",
                       "??_U@YAPEAX_K@Z", "??_V@YAXPEAX@Z"):
            with self.subTest(symbol=symbol):
                self.assertRegex(symbol, binary_check.FORBIDDEN)
        self.assertNotRegex("_aws_lc_0_44_0_OPENSSL_malloc", binary_check.FORBIDDEN)

    def test_real_object_injection(self):
        with tempfile.TemporaryDirectory(prefix="aws-lc-binary-test-") as temporary:
            root = Path(temporary)
            objects = root / "build/ssl/CMakeFiles/ssl.dir"
            objects.mkdir(parents=True)
            source = root / "probe.cc"
            clean = root / "clean.o"
            source.write_text("extern int value; int f() { return value; }\n")
            subprocess.run(["clang++", "-c", str(source), "-o", str(clean)], check=True)
            for name in binary_check.expected_sources():
                (objects / (name + ".o")).write_bytes(clean.read_bytes())
            messages = root / "messages.jsonl"
            messages.write_text(json.dumps({"reason": "build-script-executed",
                                "package_id": binary_check.PACKAGE.as_uri().replace("file:", "path+file:") + "#0.44.0",
                                "out_dir": str(root)}) + "\n")
            command = [sys.executable, "-I", "-B", str(Path(binary_check.__file__)),
                       "--cargo-messages", str(messages)]
            green = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(green.returncode, 0, green.stderr + green.stdout)
            source.write_text('extern "C" int __cxa_guard_acquire(long long *);\n'
                              'int f(long long *p) { return __cxa_guard_acquire(p); }\n')
            target = objects / (next(iter(binary_check.expected_sources())) + ".o")
            subprocess.run(["clang++", "-c", str(source), "-o", str(target)], check=True)
            red = subprocess.run(command, capture_output=True, text=True)
            print(red.stdout)
            self.assertEqual(red.returncode, 1, red.stderr + red.stdout)
            self.assertIn("FORBIDDEN", red.stdout)
            self.assertIn("__cxa_guard_acquire", red.stdout)
            target.unlink()
            missing = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(missing.returncode, 1)
            self.assertIn("неполная опись", missing.stderr)


if __name__ == "__main__":
    unittest.main()
