# Local diagnostic key bound

Based on crates.io `serde_path_to_error` 0.1.20, registry checksum
`10a9ff822e371bb5403e391ecd83e182e0e77ba7f6fe0160b795797109d1b457`.

`diagnostic-key-bound.patch` changes only deserialization diagnostic capture.
String, borrowed-string and owned-string map/enum keys longer than 256 bytes
are represented by `<oversized-key>` in the tracked path. Their original bytes
are passed unchanged to the delegated deserializer. Configuration acceptance
and values do not change; schema field names remain below this limit.

The upstream adapter copies decoded keys into active path chains, and clones
those keys again when materializing an error path. A raw YAML document limit
alone does not bound the extra copying when aliases reuse a large scalar key.
The capture cap applies before these clones, including borrowed and owned
visitor paths; it adds no second YAML traversal or new input rejection.
Only the first error path is retained. Total path depth still follows the
underlying deserializer's limits (serde_yaml for this application), so this
is not a claim that all YAML deserialization memory fits the document limit.

Tests in `src/diagnostic_tests.rs` of mihomo-config exercise the 256/257-byte
boundary, multibyte keys, all three string visitors, unchanged successful keys,
and four simultaneously active alias-expanded keys. Upstream source, API,
serialization tracking, feature settings, and dependencies are otherwise kept.
