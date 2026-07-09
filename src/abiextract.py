"""Extract function selectors and event topics from a JSON ABI file."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from keccak import keccak256


class AbiError(ValueError):
    """Raised when an ABI document or one of its entries cannot be read."""


def load_abi(path: Path) -> list:
    """Read *path* and return the ABI entry list it contains."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise AbiError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise AbiError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(document, list):
        raise AbiError(f"{path} must contain a JSON array of ABI entries")
    return document


def canonical_type(parameter: dict) -> str:
    """Return the canonical type string for a single ABI parameter."""
    kind = parameter.get("type")
    if not isinstance(kind, str) or not kind:
        raise AbiError("parameter is missing a type")
    if not kind.startswith("tuple"):
        return kind
    components = parameter.get("components")
    if not isinstance(components, list) or not components:
        raise AbiError(f"tuple type {kind} has no components")
    inner = ",".join(canonical_type(component) for component in components)
    return f"({inner}){kind[len('tuple'):]}"


def signature(entry: dict) -> str:
    """Return name(type,type,...) for a function, event or error entry."""
    name = entry.get("name")
    if not isinstance(name, str) or not name:
        raise AbiError("entry is missing a name")
    inputs = entry.get("inputs", [])
    if not isinstance(inputs, list):
        raise AbiError(f"{name}: inputs must be a list")
    types = ",".join(canonical_type(parameter) for parameter in inputs)
    return f"{name}({types})"


def digest(text: str) -> str:
    """Hash *text* with Keccak-256 and return a 0x-prefixed hex string."""
    return "0x" + keccak256(text.encode("utf-8")).hex()


def selector(entry: dict) -> str:
    """Return the four byte selector of a function entry."""
    return digest(signature(entry))[:10]


def topic(entry: dict) -> str:
    """Return the full 32 byte topic hash of an event entry."""
    return digest(signature(entry))


class SelectorCache:
    """sqlite backed memo table mapping a signature to its hash."""

    def __init__(self, path: Path) -> None:
        self._connection = sqlite3.connect(path)
        self._connection.execute(
            "CREATE TABLE IF NOT EXISTS hashes ("
            "signature TEXT PRIMARY KEY, hash TEXT NOT NULL)"
        )
        self._connection.commit()

    def lookup(self, sig: str):
        """Return the cached hash for *sig* or None when it is unknown."""
        row = self._connection.execute(
            "SELECT hash FROM hashes WHERE signature = ?", (sig,)
        ).fetchone()
        return row[0] if row else None

    def store(self, sig: str, value: str) -> None:
        """Record the hash computed for *sig*."""
        self._connection.execute(
            "INSERT OR REPLACE INTO hashes (signature, hash) VALUES (?, ?)",
            (sig, value),
        )
        self._connection.commit()

    def close(self) -> None:
        """Close the underlying sqlite connection."""
        self._connection.close()


def extract(entries: list, wanted: set, cache=None) -> list:
    """Collect rows for the entry kinds listed in *wanted*."""
    rows = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise AbiError(f"entry {index} is not an object")
        kind = entry.get("type", "function")
        if kind not in wanted:
            continue
        try:
            sig = signature(entry)
        except AbiError as exc:
            raise AbiError(f"entry {index}: {exc}") from exc
        value = cache.lookup(sig) if cache is not None else None
        if value is None:
            value = digest(sig)
            if cache is not None:
                cache.store(sig, value)
        rows.append(
            {
                "type": kind,
                "signature": sig,
                "hash": value,
                "selector": value[:10] if kind == "function" else None,
            }
        )
    rows.sort(key=lambda row: (row["type"], row["signature"]))
    return rows


def format_table(rows: list) -> str:
    """Render rows as fixed width text, one entry per line."""
    lines = []
    for row in rows:
        label = row["selector"] or row["hash"]
        lines.append(f"{row['type']:<9}{row['signature']} {label}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser used by the command line entry point."""
    parser = argparse.ArgumentParser(
        prog="abiextract",
        description="Print function selectors and event topics from an ABI file.",
    )
    parser.add_argument("abi", type=Path, help="path to the ABI JSON document")
    parser.add_argument("--selectors", action="store_true", help="include functions")
    parser.add_argument("--events", action="store_true", help="include events")
    parser.add_argument("--errors", action="store_true", help="include custom errors")
    parser.add_argument(
        "--json", action="store_true", dest="as_json", help="emit records as JSON"
    )
    parser.add_argument(
        "--cache", type=Path, help="sqlite file used to memoise hashes"
    )
    return parser


def main(argv=None) -> int:
    """Run the command line interface and return a process exit code."""
    args = build_parser().parse_args(argv)
    wanted = set()
    if args.selectors or not (args.events or args.errors):
        wanted.add("function")
    if args.events:
        wanted.add("event")
    if args.errors:
        wanted.add("error")
    try:
        entries = load_abi(args.abi)
        cache = SelectorCache(args.cache) if args.cache else None
        try:
            rows = extract(entries, wanted, cache)
        finally:
            if cache is not None:
                cache.close()
    except AbiError as exc:
        print(f"abiextract: {exc}", file=sys.stderr)
        return 2
    if args.as_json:
        print(json.dumps(rows, indent=2))
    else:
        print(format_table(rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
