"""A successful export retains Rust compile-time fixture dependencies."""
import test_export_public_source_tree as base


class RustClosure(base.ExportFixture):
    def test_excluded_compile_time_input_refuses_before_writing_tree(self):
        for macro in ("include_str", "include_bytes"):
            with self.subTest(macro=macro):
                commit = self.commit({"src/lib.rs": macro + '!("../ops/fixture.txt");',
                                      "ops/fixture.txt": "synthetic fixture"})
                code, _ = self.run_export(commit)
                self.assertNotEqual(code, 0)
                self.assertIn("rust-include-dependency-missing",
                              {r["class"] for r in self.read_report()["failures"]})
                self.assertFalse(self.out.exists())
                self.report.unlink()

    def test_retained_relative_input_passes(self):
        commit = self.commit({"src/lib.rs": 'include_str!("nested/../fixture.txt");',
                              "src/fixture.txt": "synthetic fixture"})
        code, _ = self.run_export(commit)
        self.assertEqual(code, 0)

    def test_missing_input_also_refuses_when_not_tracked_in_private_source(self):
        commit = self.commit({"src/lib.rs": 'include_bytes!("absent.header");'})
        code, _ = self.run_export(commit)
        self.assertNotEqual(code, 0)
        self.assertFalse(self.out.exists())
