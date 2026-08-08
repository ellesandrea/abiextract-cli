# abiextract-cli

`abiextract` reads a contract ABI JSON file and prints the four byte function
selectors and the thirty two byte event topics derived from each signature.
Selector tables in dashboards drift; the ABI file does not, so the tool treats
it as the source of truth.

## Behaviour

- Canonicalises parameters before hashing, so tuple and array types keep their
  component list: `(uint256,address)[]` stays `(uint256,address)[]`.
- Prints `0x`-prefixed selectors for `function` entries and full topics for
  `event` entries; `error` entries are opt-in.
- Sorts rows by kind and signature so repeated runs produce identical diffs.
- Rejects documents that are not a JSON array and reports the index of any
  entry whose signature cannot be built.
- `--cache` keeps a sqlite table of signature to hash, which helps cron jobs
  that re-read the same ABI every few minutes.

## Usage

    abiextract token.abi.json --selectors
    abiextract token.abi.json --events --json
    abiextract token.abi.json --selectors --cache .abiextract.sqlite3

Output is one row per entry, padded so the hash column lines up:

    function transfer(address,uint256)          0xa9059cbb
    event    Transfer(address,address,uint256)  0xddf252ad...

With `--json` the rows are emitted as objects carrying `type`, `signature`,
`hash` and a `selector` field that is null for events.

## Caveats

- Only the JSON ABI format is understood; human readable ABI strings are not.
- Anonymous events still receive a topic hash, but no node indexes them, so
  the value is informational.
- The sqlite cache is a convenience only; removing the file costs one rehash
  per entry on the next run.

## Tests

    python -m unittest discover -s tests
