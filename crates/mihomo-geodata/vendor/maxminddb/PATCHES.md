# Local maxminddb 0.29.0 resource budgets

Upstream: <https://github.com/oschwald/maxminddb-rust>, crates.io `maxminddb` 0.29.0,
ISC license. `UPSTREAM.json` records the crates.io archive checksum and SHA-256
of every retained upstream file. Source, manifest and license are retained from
the published crate; upstream benchmarks and external test databases are omitted.

Only `src/decoder.rs` changes upstream production code. `decode-budgets.patch`
is the complete zero-context unified diff against the published source (apply
with `git apply --unidiff-zero` after verifying the upstream hash). No tree parser,
lookup algorithm, schema logic or public API is replaced.

Each `Decoder::new` / `new_with_limit` starts independent budgets:

- At most 65,536 header visits, pointer follows and skipped values combined.
- At most 1 MiB of cumulative string/bytes payload processed by the decoder.

Header decoding, pointer dereferencing and recursive skipping charge the same
work counter. String and bytes decoding charges before handing borrowed data to
serde visitors, including identifier and `decode_path` string fast paths.
Skipped strings/bytes charge the same payload counter. Every repeated pointer
reference is charged again. Peeking or restoring a saved pointer restores only
the cursor; it never refunds resource budgets.

These caps prevent compact pointer graphs from amplifying metadata strings into
large owned allocations, and prevent unknown-field `IgnoredAny` walks from
expanding a shallow shared DAG exponentially. Existing recursion-depth checks
remain. The limits apply to this project's country lookup use; larger decoded
records fail closed. There is no lifetime-wide quota: metadata, each full record
decode and each path decode receive fresh counters.

Project tests in `../../src/tests.rs` cover safe 2 MiB logical repeated-string
metadata backed by one 128 KiB string, 17/20-level shared DAGs in metadata and
unknown country fields, repeated identifiers/path keys, direct string pointers,
bytes cloning before the visitor, exact 1 MiB payload and 65,536-work boundaries,
and repeated independent lookups. All are synthetic; no OOM-scale fixture runs.

`mihomo-geodata` disables default features and does not enable `mmap` or
`unsafe-str-decode`. The local budget patch does not change the safety contract
of upstream's optional unsafe UTF-8 feature.
