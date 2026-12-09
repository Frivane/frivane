#!/usr/bin/env python3
"""Пять форм повторного ревью: исходник, добавленные строки и реальный nm."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check
import review_mutations

FORMS = {
    "scope-shadow": """constexpr int N = 7;
int f(int N) { static int probe = N; return probe; }
int call() { return f(g_value); }
""",
    "multiline-macro": """#define HOLD(v) static int probe = (v)
int f() {
  HOLD(
    g_value
  );
  return probe;
}
int call() { return f(); }
""",
    "raw-nested": '''int f() {
  const char *noise = R"tag(" } // static int fake = invoke();
{ )tag";
  if (noise) { { static int probe{g_value}; return probe; } }
  return 0;
}
int call() { return f(); }
''',
    "nested-direct": """int f() {
  if (g_value) { for (;;) { static int probe((g_value)); return probe; } }
  return 0;
}
int call() { return f(); }
""",
    "macro-paste": """#define JOIN(a,b) a##b
#define HOLD(v) JOIN(sta,tic) int probe = (v)
int f() { HOLD(g_value); return probe; }
int call() { return f(); }
""",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compile", action="store_true")
    args = parser.parse_args()
    entry = review_mutations.extension_entry()
    failures = []
    with tempfile.TemporaryDirectory(prefix="aws-lc-rereview-") as temporary:
        for name, body in FORMS.items():
            source = "extern int g_value;\n" + body
            current = entry["current"].replace(check.ORDER_ANCHOR, source + "\n" + check.ORDER_ANCHOR, 1)
            whole = check.findings_in(source)
            patch = check.patch_findings(current, entry["upstream"], check.EXT)
            print(f"form {name}: source={whole} patch={patch}", flush=True)
            if not whole or not patch:
                failures.append(name)
            if args.compile:
                path = Path(temporary) / (name + ".cc")
                path.write_text(source)
                obj = path.with_suffix(".o")
                subprocess.run(["clang++", "-std=c++17", "-fno-exceptions", "-fno-rtti",
                                "-O0", "-c", str(path), "-o", str(obj)], check=True)
                symbols = subprocess.check_output(["nm", "-u", str(obj)], text=True)
                print(f"nm {name}:\n{symbols}")
                if not all("__cxa_guard_" + suffix in symbols for suffix in ("acquire", "release")):
                    failures.append("compiler-" + name)
    control = 'const char *text = R"tag(" } static int fake = invoke(); { )tag";\n'
    current = entry["current"].replace(check.ORDER_ANCHOR, control + check.ORDER_ANCHOR, 1)
    if check.findings_in(control) or check.patch_findings(current, entry["upstream"], check.EXT):
        failures.append("raw-control")
    print(f"rereview forms: {len(FORMS)}; failures: {failures}")
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
