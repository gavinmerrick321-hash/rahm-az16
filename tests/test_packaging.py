"""Packaging checks only; original policy tests remain unmodified."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('integrity', ROOT / 'tools/check_integrity.py')
integrity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(integrity)

class PreservationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        for name in ('archives', 'baseline', 'source', 'provenance'):
            shutil.copytree(ROOT / name, self.root / name)
    def tearDown(self):
        self.temp.cleanup()
    def test_pristine(self):
        self.assertTrue(integrity.check(self.root)['ok'])
    def test_result_tampering_detected_without_repair(self):
        p = self.root / 'baseline/2026-10-19/outputs/SUMMARY.json'
        p.write_text('{}\n')
        self.assertFalse(integrity.check(self.root)['ok'])
        self.assertEqual(p.read_text(), '{}\n')
    def test_source_change_detected(self):
        p = self.root / 'source/run_az16.py'
        p.write_bytes(p.read_bytes() + b'\n# altered\n')
        self.assertFalse(integrity.check(self.root)['ok'])
    def test_missing_baseline_file_detected(self):
        (self.root / 'baseline/2026-10-19/INITIAL_FAILURE_01.txt').unlink()
        self.assertFalse(integrity.check(self.root)['ok'])

if __name__ == '__main__':
    unittest.main()
