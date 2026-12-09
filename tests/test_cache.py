import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import abiextract


class CacheTest(unittest.TestCase):
    def test_second_pass_reads_stored_hash(self):
        entry = {"type": "function", "name": "approve", "inputs": []}
        with tempfile.TemporaryDirectory() as tmp:
            cache = abiextract.SelectorCache(Path(tmp) / "hashes.sqlite3")
            first = abiextract.extract([entry], {"function"}, cache)
            stored = cache.lookup(first[0]["signature"])
            cache.close()
        self.assertEqual(stored, first[0]["hash"])
        self.assertEqual(stored[:10], abiextract.selector(entry))

    def test_missing_signature_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = abiextract.SelectorCache(Path(tmp) / "hashes.sqlite3")
            self.assertIsNone(cache.lookup("unknown()"))
            cache.close()


if __name__ == "__main__":
    unittest.main()
