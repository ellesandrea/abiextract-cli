import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import abiextract
from keccak import keccak256


class KeccakTest(unittest.TestCase):
    def test_empty_input_vector(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_transfer_selector(self):
        entry = {
            "type": "function",
            "name": "transfer",
            "inputs": [{"type": "address"}, {"type": "uint256"}],
        }
        self.assertEqual(abiextract.selector(entry), "0xa9059cbb")

    def test_transfer_event_topic(self):
        entry = {
            "type": "event",
            "name": "Transfer",
            "inputs": [
                {"type": "address"},
                {"type": "address"},
                {"type": "uint256"},
            ],
        }
        self.assertEqual(
            abiextract.topic(entry),
            "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        )


class SignatureTest(unittest.TestCase):
    def test_tuple_array_is_canonicalised(self):
        entry = {
            "name": "fill",
            "inputs": [
                {
                    "type": "tuple[]",
                    "components": [{"type": "uint256"}, {"type": "address"}],
                }
            ],
        }
        self.assertEqual(abiextract.signature(entry), "fill((uint256,address)[])")

    def test_missing_name_is_rejected(self):
        with self.assertRaises(abiextract.AbiError):
            abiextract.signature({"inputs": []})


class ExtractTest(unittest.TestCase):
    def test_rows_are_sorted_and_filtered(self):
        entries = [
            {"type": "event", "name": "Ping", "inputs": []},
            {"type": "function", "name": "zeta", "inputs": []},
            {"type": "function", "name": "alpha", "inputs": []},
        ]
        rows = abiextract.extract(entries, {"function"})
        self.assertEqual([row["signature"] for row in rows], ["alpha()", "zeta()"])

    def test_cache_roundtrip(self):
        entries = [{"type": "function", "name": "ping", "inputs": []}]
        with tempfile.TemporaryDirectory() as tmp:
            cache = abiextract.SelectorCache(Path(tmp) / "cache.sqlite3")
            first = abiextract.extract(entries, {"function"}, cache)
            second = abiextract.extract(entries, {"function"}, cache)
            cache.close()
        self.assertEqual(first, second)
        self.assertEqual(first[0]["selector"], abiextract.selector(entries[0]))


class CliTest(unittest.TestCase):
    def test_sample_abi_prints_selectors(self):
        abi_path = ROOT / "examples" / "token.abi.json"
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            exit_code = abiextract.main([str(abi_path), "--selectors", "--json"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(exit_code, 0)
        names = [row["signature"] for row in payload]
        self.assertIn("transfer(address,uint256)", names)


if __name__ == "__main__":
    unittest.main()
