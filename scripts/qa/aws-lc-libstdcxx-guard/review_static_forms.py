#!/usr/bin/env python3
"""The sixteen local-static forms from the second independent review.

Every form is checked both as a complete source and as added patch lines.
--compile also builds each source with clang++ and checks nm on the build host.
This is a regression suite, not an independent review verdict.
"""

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check
import review_mutations

GLOBALS = """extern int g_aegis_key_share_index;
extern int SSL_get_ex_new_index(int, void *, void *, void *, void *);
"""
VALUE = "g_aegis_key_share_index"
CALL = "SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr)"


def local(declaration):
    return f"void f() {{ {declaration} }}\nvoid call() {{ f(); }}\n"


FORMS = {
    "A": local(f"static int aegis_probe{{{VALUE}}};"),
    "B": local(f"static auto aegis_probe = {VALUE};"),
    "C": local(f"static int aegis_probe({VALUE} + 0);"),
    "D": (f"template<typename T> void f() {{ static int aegis_probe = {VALUE}; }}\n"
          "void call() { f<int>(); }\n"),
    "E": (f"inline void f() {{ static int aegis_probe = {VALUE}; }}\n"
          "void call() { f(); }\n"),
    "F": (f"#define AEGIS_HOLD static const int aegis_probe = {CALL};\n"
          "void f() { AEGIS_HOLD; }\nvoid call() { f(); }\n"),
    "G": local(f"static int aegis_probe({VALUE});"),
    "H": local(f"static int aegis_probe(({VALUE}));"),
    "I": local(f"static int aegis_probe({CALL});"),
    "J": local(f"static int aegis_probe{{{CALL}}};"),
    "K": f"#define AEGIS_INDEX {VALUE}\n" + local("static int aegis_probe = AEGIS_INDEX;"),
    "L": ("#define AEGIS_HOLD(v) static int aegis_probe = (v)\n"
          f"inline void f() {{ AEGIS_HOLD({VALUE}); }}\nvoid call() {{ f(); }}\n"),
    "M": ("template<typename T> struct Box { Box() {} explicit Box(T) {} ~Box() {} };\n"
          "template<typename T> void f(T value) { static Box<T> aegis_probe(value); }\n"
          "void call() { f(1); }\n"),
    "N": ("template<int &R> void f() { static int aegis_probe = R; }\n"
          f"void call() {{ f<{VALUE}>(); }}\n"),
    "O": ("struct G { static int kIndex; };\n"
          "template<typename T> void f() { static int aegis_probe = T::kIndex; }\n"
          "void call() { f<G>(); }\n"),
    "P": "void f(int N) { static int aegis_probe = N; }\nvoid call() { f(1); }\n",
}
CONTROLS = {
    "literal": local("static const int aegis_probe = 1;"),
    "file-scope": f"static int aegis_probe = {VALUE};\n",
    "address": local(f"static int *aegis_probe = &{VALUE};"),
    "value-template": ("template<int N> void f() { static int aegis_probe = N; }\n"
                       "void call() { f<3>(); }\n"),
    "prototype": "static int f(int value);\n",
    "local-prototype": "void f() { static int probe(int value); }\n",
    "constant-macro": "#define AEGIS_INDEX 7\n" + local("static int probe = AEGIS_INDEX;"),
    "constant-parameter-macro": ("#define AEGIS_HOLD(v) static int probe = (v)\n"
                                 "void f() { AEGIS_HOLD(1); }\n"),
}


def patch_hits(entry, source):
    anchor = check.ORDER_ANCHOR
    if entry["current"].count(anchor) != 1:
        raise SystemExit("expected one extension-order anchor")
    current = entry["current"].replace(anchor, source + "\n" + anchor, 1)
    return check.patch_findings(current, entry["upstream"])


def compiler_guard(source, name, directory):
    path = directory / f"form-{name}.cc"
    if name in {"E", "L"}:
        header, caller = source.rsplit("void call()", 1)
        (directory / f"form-{name}.h").write_text(GLOBALS + header)
        path.write_text(f'#include "form-{name}.h"\nvoid call()' + caller)
    else:
        path.write_text(GLOBALS + source)
    obj = path.with_suffix(".o")
    subprocess.run(["clang++", "-std=c++17", "-fno-exceptions", "-fno-rtti",
                    "-c", "-O0", str(path), "-o", str(obj)], check=True)
    symbols = subprocess.check_output(["nm", "-u", str(obj)], text=True)
    acquire = "__cxa_guard_acquire" in symbols
    release = "__cxa_guard_release" in symbols
    print(f"compiler {name}: acquire={acquire} release={release}")
    return acquire and release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compile", action="store_true")
    args = parser.parse_args()
    entry = review_mutations.extension_entry()
    failures = []
    # A changed macro definition must taint its unchanged invocation too.
    old = "#define AEGIS_HOLD(v) static int probe = 1\nvoid f() { AEGIS_HOLD(1); }\n"
    new = old.replace("probe = 1", "probe = (v)").replace("HOLD(1)", "HOLD(g_value)")
    old_invocation = new.replace("probe = (v)", "probe = 1")
    propagated = bool(check.patch_findings(new, old_invocation))
    print(f"changed macro, unchanged invocation: {propagated}")
    if not propagated:
        failures.append("macro-definition-propagation")
    with tempfile.TemporaryDirectory(prefix="aws-lc-static-forms-") as temporary:
        for name, source in FORMS.items():
            whole = bool(check.findings_in(GLOBALS + source))
            patch = bool(patch_hits(entry, source))
            print(f"form {name}: source={whole} patch={patch}")
            if not whole or not patch:
                failures.append(name)
            if args.compile and not compiler_guard(source, name, Path(temporary)):
                failures.append(f"compiler-{name}")
        for name, source in CONTROLS.items():
            whole = check.findings_in(GLOBALS + source)
            patch = patch_hits(entry, source)
            print(f"control {name}: source={whole} patch={patch}")
            if whole or patch:
                failures.append(f"control-{name}")
    print(f"review forms: {len(FORMS)}; controls: {len(CONTROLS)}; failures: {failures}")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
