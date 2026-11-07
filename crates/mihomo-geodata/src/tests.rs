use super::*;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};

const COUNTRY: &[u8] = include_bytes!("../tests/data/country.mmdb");
const META: &[u8] = include_bytes!("../tests/data/meta.mmdb");
const SING: &[u8] = include_bytes!("../tests/data/sing.mmdb");

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

#[test]
fn all_schemas_match_ipv4_ipv6_and_unknown_addresses_without_live_data() {
    for fixture in [COUNTRY, META, SING] {
        let database = CountryMatcher::from_bytes(fixture.to_vec()).unwrap();
        for address in ["127.0.0.1", "2001:db8:123::1"] {
            assert!(database.matches(ip(address), "zz").unwrap());
            assert!(!database.matches(ip(address), "aa").unwrap());
        }
        assert!(database.matches(ip("192.0.2.123"), "aa").unwrap());
        for address in ["198.51.100.1", "2001:db9::1"] {
            assert!(!database.matches(ip(address), "zz").unwrap());
        }
        assert!(!database.matches(ip("127.0.0.1"), "").unwrap());
    }
}

#[test]
fn geoip2_uses_country_only_without_registered_country_fallback_and_lowers_iso_code() {
    let database =
        CountryMatcher::from_bytes(include_bytes!("../tests/data/country-details.mmdb").to_vec())
            .unwrap();
    assert!(database.matches(ip("192.0.2.1"), "zz").unwrap());
    assert!(!database.matches(ip("192.0.2.1"), "xy").unwrap());
    for address in ["192.0.2.2", "192.0.2.3", "192.0.2.5"] {
        assert!(!database.matches(ip(address), "xy").unwrap());
    }
    assert!(database.matches(ip("192.0.2.4"), "xy").unwrap());
    // The rules layer passes lowercase tags; the database lowers only GeoIP2.
    assert!(!database.matches(ip("192.0.2.4"), "XY").unwrap());
}

#[test]
fn meta_accepts_multiple_arbitrary_tags_and_preserves_their_case_like_go() {
    let database =
        CountryMatcher::from_bytes(include_bytes!("../tests/data/meta-details.mmdb").to_vec())
            .unwrap();
    for tag in ["zz", "xy"] {
        assert!(database.matches(ip("192.0.2.1"), tag).unwrap());
        assert!(!database.matches(ip("192.0.2.2"), tag).unwrap());
    }
    assert!(database.matches(ip("192.0.2.2"), "ZZ").unwrap());
    assert!(database.matches(ip("192.0.2.4"), "private-tag").unwrap());
    for address in ["192.0.2.3", "192.0.2.5"] {
        assert!(!database.matches(ip(address), "zz").unwrap());
    }
    assert!(!database.matches(ip("192.0.2.4"), "").unwrap());
    let baseline = CountryMatcher::from_bytes(META.to_vec()).unwrap();
    assert!(baseline.matches(ip("192.0.2.1"), "bb").unwrap());
}

#[test]
fn sing_preserves_stored_case_and_supports_arbitrary_nonempty_tags() {
    let database =
        CountryMatcher::from_bytes(include_bytes!("../tests/data/sing-details.mmdb").to_vec())
            .unwrap();
    assert!(!database.matches(ip("192.0.2.1"), "zz").unwrap());
    assert!(database.matches(ip("192.0.2.1"), "ZZ").unwrap());
    assert!(!database.matches(ip("192.0.2.2"), "zz").unwrap());
    assert!(database.matches(ip("192.0.2.3"), "private-tag").unwrap());
}

#[test]
fn ipv4_mapped_addresses_follow_go_and_ipv6_in_ipv4_only_database_is_a_miss() {
    let database =
        CountryMatcher::from_bytes(include_bytes!("../tests/data/country-v4.mmdb").to_vec())
            .unwrap();
    assert!(database.matches(ip("192.0.2.1"), "aa").unwrap());
    assert!(database.matches(ip("::ffff:192.0.2.1"), "aa").unwrap());
    assert!(!database.matches(ip("2001:db8::1"), "aa").unwrap());
    assert!(!database.matches(ip("::192.0.2.1"), "aa").unwrap());
}

#[test]
fn header_metadata_layout_and_separator_errors_fail_initialization_with_fixed_errors() {
    let mut invalid_separator = COUNTRY.to_vec();
    let valid = maxminddb::Reader::from_source(COUNTRY).unwrap();
    let separator =
        valid.metadata().node_count as usize * valid.metadata().record_size as usize / 4;
    invalid_separator[separator] = 1;
    let fixtures = [
        b"not an MMDB database".to_vec(),
        COUNTRY[..COUNTRY.len() - 10].to_vec(),
        include_bytes!("../tests/data/invalid-binary-format-major-version.mmdb").to_vec(),
        include_bytes!("../tests/data/invalid-ip-version.mmdb").to_vec(),
        include_bytes!("../tests/data/invalid-record-size.mmdb").to_vec(),
        include_bytes!("../tests/data/invalid-node-count.mmdb").to_vec(),
        include_bytes!("../tests/data/invalid-database-type.mmdb").to_vec(),
        invalid_separator,
    ];
    for fixture in fixtures {
        let error = CountryMatcher::from_bytes(fixture).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "invalid GeoIP database");
    }
}

#[test]
fn record_schema_pointer_and_array_errors_are_reported_at_lookup_without_unbounded_allocation() {
    for fixture in [
        include_bytes!("../tests/data/meta-invalid-item.mmdb").as_slice(),
        include_bytes!("../tests/data/meta-too-many-tags.mmdb"),
        include_bytes!("../tests/data/meta-huge-array.mmdb"),
        include_bytes!("../tests/data/meta-wrong-schema.mmdb"),
        include_bytes!("../tests/data/sing-wrong-schema.mmdb"),
        include_bytes!("../tests/data/bad-pointer.mmdb"),
    ] {
        let database = CountryMatcher::from_bytes(fixture.to_vec()).unwrap();
        let error = database.matches(ip("192.0.2.1"), "aa").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "invalid GeoIP database record");
    }
    let database =
        CountryMatcher::from_bytes(include_bytes!("../tests/data/corrupt-record.mmdb").to_vec())
            .unwrap();
    assert_eq!(
        database.matches(ip("127.0.0.1"), "zz").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn cyclic_tree_lookup_is_bounded_without_iterating_or_indexing_the_database() {
    let database =
        CountryMatcher::from_bytes(include_bytes!("../tests/data/cyclic-tree.mmdb").to_vec())
            .unwrap();
    for address in ["192.0.2.1", "2001:db8::1"] {
        assert!(!database.matches(ip(address), "zz").unwrap());
    }
}

#[test]
fn bounded_reader_handles_short_reads_exact_limit_extra_byte_and_io_failure() {
    struct Short<R>(R);
    impl<R: Read> Read for Short<R> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let count = output.len().min(3);
            self.0.read(&mut output[..count])
        }
    }
    assert_eq!(
        read_limited(Short(Cursor::new(b"12345")), 5).unwrap(),
        b"12345"
    );
    let error = read_limited(Short(Cursor::new(b"123456")), 5).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "GeoIP database exceeds 64 MiB");
    struct Failed;
    impl Read for Failed {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    let error = read_limited(Failed, 5).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "cannot read GeoIP database");
}

#[test]
fn public_byte_limit_rejects_oversized_input_before_ecosystem_decoding() {
    let error = CountryMatcher::from_bytes(vec![0; MAX_DATABASE_BYTES + 1])
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "GeoIP database exceeds 64 MiB");
}

static TEMP_ID: AtomicU64 = AtomicU64::new(0);
struct Temporary(std::path::PathBuf);
impl Temporary {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "mihomo-geoip-{}-{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        )))
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn load_owns_bytes_after_file_removal_and_does_not_report_paths() {
    let temporary = Temporary::new();
    std::fs::write(&temporary.0, META).unwrap();
    let database = CountryMatcher::load(&temporary.0).unwrap();
    std::fs::remove_file(&temporary.0).unwrap();
    assert!(database.matches(ip("192.0.2.1"), "bb").unwrap());
    let error = CountryMatcher::load(&temporary.0).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert_eq!(error.to_string(), "cannot open GeoIP database");
}

#[test]
fn sparse_oversized_file_is_rejected_before_reading_its_declared_size() {
    let temporary = Temporary::new();
    let file = std::fs::File::create(&temporary.0).unwrap();
    file.set_len(MAX_DATABASE_BYTES as u64 + 1).unwrap();
    drop(file);
    let error = CountryMatcher::load(&temporary.0).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "GeoIP database exceeds 64 MiB");
}

#[test]
fn matcher_is_shareable_and_debug_omits_data_and_descriptions() {
    fn shareable<T: Send + Sync>() {}
    shareable::<CountryMatcher>();
    let database = CountryMatcher::from_bytes(META.to_vec()).unwrap();
    assert_eq!(format!("{database:?}"), "CountryMatcher { .. }");
}

#[test]
fn metadata_pointer_reuse_and_ignored_dags_have_per_decode_work_and_byte_limits() {
    for fixture in [
        include_bytes!("../tests/data/budget-metadata-strings.mmdb").as_slice(),
        include_bytes!("../tests/data/budget-metadata-dag-17.mmdb"),
        include_bytes!("../tests/data/budget-metadata-dag-20.mmdb"),
    ] {
        let error = CountryMatcher::from_bytes(fixture.to_vec()).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "invalid GeoIP database");
    }
}

#[test]
fn unknown_country_fields_identifiers_and_meta_pointer_strings_share_decode_budgets() {
    for fixture in [
        include_bytes!("../tests/data/budget-record-dag-17.mmdb").as_slice(),
        include_bytes!("../tests/data/budget-record-dag-20.mmdb"),
        include_bytes!("../tests/data/budget-record-strings.mmdb"),
        include_bytes!("../tests/data/budget-record-bytes.mmdb"),
        include_bytes!("../tests/data/budget-record-keys.mmdb"),
        include_bytes!("../tests/data/budget-meta-pointer-strings.mmdb"),
    ] {
        let database = CountryMatcher::from_bytes(fixture.to_vec()).unwrap();
        for _ in 0..2 {
            let error = database.matches(ip("192.0.2.1"), "aa").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "invalid GeoIP database record");
        }
    }
    let reader = maxminddb::Reader::from_source(
        include_bytes!("../tests/data/budget-record-keys.mmdb").as_slice(),
    )
    .unwrap();
    let result = reader.lookup(ip("192.0.2.1")).unwrap();
    assert!(result
        .decode_path::<&str>(&[maxminddb::PathElement::Key("absent")])
        .is_err());
}

#[test]
fn bytes_budget_is_checked_before_an_owned_visitor_can_clone_reused_data() {
    use serde::de::{Deserializer, Visitor};
    struct OwnedBytes(Vec<u8>);
    impl<'de> serde::Deserialize<'de> for OwnedBytes {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct BytesVisitor;
            impl<'de> Visitor<'de> for BytesVisitor {
                type Value = OwnedBytes;
                fn expecting(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
                    output.write_str("bytes")
                }
                fn visit_borrowed_bytes<E: serde::de::Error>(
                    self,
                    bytes: &'de [u8],
                ) -> Result<Self::Value, E> {
                    // Model an owned serde visitor without retaining megabytes
                    // in the test after each element. The decoder must reject
                    // the ninth 128 KiB reference before reaching this method.
                    let owned = OwnedBytes(bytes.to_vec());
                    COPIED.with(|copied| copied.set(copied.get() + owned.0.len()));
                    Ok(owned)
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
    thread_local! {
        static COPIED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    COPIED.with(|copied| copied.set(0));
    let reader = maxminddb::Reader::from_source(
        include_bytes!("../tests/data/budget-owned-bytes.mmdb").as_slice(),
    )
    .unwrap();
    let result = reader.lookup(ip("192.0.2.1")).unwrap();
    let error = result.decode::<Vec<OwnedBytes>>().err().unwrap();
    assert!(error.to_string().contains("decode byte budget exceeded"));
    COPIED.with(|copied| assert_eq!(copied.get(), 1024 * 1024));
}

#[test]
fn repeated_lookups_and_path_decodes_receive_fresh_budgets() {
    let reader = maxminddb::Reader::from_source(COUNTRY).unwrap();
    let result = reader.lookup(ip("192.0.2.1")).unwrap();
    let matcher = CountryMatcher::from_bytes(META.to_vec()).unwrap();
    for _ in 0..20_000 {
        assert!(matcher.matches(ip("192.0.2.1"), "aa").unwrap());
        assert_eq!(
            result
                .decode_path::<&str>(&[
                    maxminddb::PathElement::Key("country"),
                    maxminddb::PathElement::Key("iso_code"),
                ])
                .unwrap(),
            Some("AA"),
        );
    }
}

#[test]
fn ignored_any_skip_work_budget_accepts_exact_boundary_and_rejects_next_operation() {
    let reader = maxminddb::Reader::from_source(
        include_bytes!("../tests/data/budget-skip-exact-steps.mmdb").as_slice(),
    )
    .unwrap();
    assert!(reader
        .lookup(ip("192.0.2.1"))
        .unwrap()
        .decode::<serde::de::IgnoredAny>()
        .unwrap()
        .is_some());
    let reader = maxminddb::Reader::from_source(
        include_bytes!("../tests/data/budget-skip-excess-steps.mmdb").as_slice(),
    )
    .unwrap();
    let error = reader
        .lookup(ip("192.0.2.1"))
        .unwrap()
        .decode::<serde::de::IgnoredAny>()
        .err()
        .unwrap();
    assert!(error.to_string().contains("decode step budget exceeded"));
}
