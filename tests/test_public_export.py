import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("verify_export", ROOT / "tools/check_public_export.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

class PublicExportTest(unittest.TestCase):
    def test_export(self):
        self.assertEqual(mod.scan(ROOT), [])

    def test_bad_fields_are_rejected(self):
        for value, category in [
            ("192.168.42.1", "private IP"), ("fd.ab.33", None),
            ("02:12:34:56:78:90", "MAC address"),
            ("node.sample.ts.net", "tailnet domain"),
            (r"C:\Users\Example\settings.txt", "personal path"),
            ("ghi@example.net", "email address"),
            ("ghp_" + "X" * 36, "secret format"),
        ]:
            with self.subTest(category=category):
                if category:
                    self.assertIn(category, mod.findings(value))
                else:
                    self.assertEqual(mod.findings(value), [])

    def test_documentation_fixture_is_safe(self):
        self.assertEqual(mod.findings("192.0.2.20 sensor.demo.example"), [])

    def test_unknown_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "unknown.py").write_text("safe content", encoding="utf-8")
            self.assertIn("unknown.py: not allowlisted", mod.scan(folder))
