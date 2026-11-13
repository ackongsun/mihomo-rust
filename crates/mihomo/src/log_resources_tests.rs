//! No writer is opened: these guards only inspect synthetic resource paths.
use std::{fs, path::PathBuf};

use mihomo_config::parse_config_str;
use mihomo_core::RuntimeSnapshot;
use serde_json::json;

use super::*;

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(
            nix::unistd::mkdtemp(&std::env::temp_dir().join("mihomo-log-resource-XXXXXX")).unwrap(),
        )
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn snapshot(path: Option<&str>, http: bool) -> RuntimeSnapshot {
    let mut config = json!({"profile": {"store-selected": false, "store-fake-ip": false}});
    if let Some(path) = path {
        let mut provider = json!({"type": if http { "http" } else { "file" },
                                  "behavior": "domain", "format": "text"});
        if !path.is_empty() {
            provider["path"] = json!(path);
        }
        if http {
            provider["url"] = json!("http://127.0.0.1:9/synthetic-rule-source");
        }
        config["rule-providers"] = json!({"synthetic": provider});
        config["rules"] = json!(["RULE-SET,synthetic,DIRECT", "MATCH,DIRECT"]);
    }
    RuntimeSnapshot::from_config(&parse_config_str(&config.to_string()).unwrap()).unwrap()
}

fn rejected(directory: &Directory, paths: &[PathBuf], snapshots: &[&RuntimeSnapshot]) {
    let error = validate(&directory.0, paths, snapshots).unwrap_err();
    assert_eq!(error.to_string(), "logging resource validation failed");
    assert!(!format!("{error:?}").contains("mihomo-log-resource"));
}

fn namespace_rejected(directory: &Directory, logs: &[PathBuf], snapshots: &[&RuntimeSnapshot]) {
    let result = validate(&directory.0, logs, snapshots);
    // Check purity before the expected error, so the red test also detects a
    // guard that tries to resolve the conflict by creating files/directories.
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
    let error = result.unwrap_err();
    assert_eq!(error.to_string(), "logging resource validation failed");
}

#[test]
fn directory_namespace_collisions_log_base_cannot_be_a_provider_parent_directory() {
    let directory = Directory::new();
    for http in [false, true] {
        let provider = snapshot(Some("rules/file.txt"), http);
        namespace_rejected(&directory, &[directory.0.join("rules")], &[&provider]);
    }
}

#[test]
fn directory_namespace_collisions_log_parents_cannot_occupy_fixed_file_names() {
    let directory = Directory::new();
    for name in [
        "config.yaml",
        "cache.db",
        "selected-cache",
        "fake-ip-cache",
        "Country.mmdb",
        "geoip.db",
        "geoip.metadb",
        "GeoSite.dat",
    ] {
        namespace_rejected(&directory, &[directory.0.join(name).join("new.log")], &[]);
    }
}

#[test]
fn directory_namespace_collisions_old_log_families_cannot_be_new_log_directories() {
    let directory = Directory::new();
    let old = directory.0.join("core.log");
    for parent in [
        "core.log",
        "core.log.1",
        "core.log.9999.gz",
        "core.log.01",
        "core.log.+1.gz",
    ] {
        let new = directory.0.join(parent).join("nested/new.log");
        namespace_rejected(&directory, &[old.clone(), new.clone()], &[]);
        namespace_rejected(&directory, &[new, old.clone()], &[]);
    }
}

#[test]
fn directory_namespace_collisions_provider_directories_cannot_occupy_log_backup_families() {
    let directory = Directory::new();
    for http in [false, true] {
        for parent in [
            "core.log.1",
            "core.log.9999.gz",
            "core.log.01.gz",
            "core.log.+1",
        ] {
            let provider = snapshot(Some(&format!("{parent}/rules.txt")), http);
            namespace_rejected(&directory, &[directory.0.join("core.log")], &[&provider]);
        }
    }
}

#[test]
fn directory_namespace_collisions_provider_files_cannot_be_log_parent_directories() {
    let directory = Directory::new();
    for http in [false, true] {
        let provider = snapshot(Some("rules.txt"), http);
        namespace_rejected(
            &directory,
            &[directory.0.join("rules.txt/nested/core.log")],
            &[&provider],
        );
    }
}

#[test]
fn directory_namespace_collisions_future_geo_aliases_reserve_bases_and_parents_in_all_cases() {
    let directory = Directory::new();
    for alias in ["COUNTRY.MMDB", "GeoIP.DB", "GEOIP.METADB", "GEOSITE.DAT"] {
        namespace_rejected(&directory, &[directory.0.join(alias)], &[]);
        namespace_rejected(&directory, &[directory.0.join(alias).join("new.log")], &[]);
    }
}

#[test]
fn directory_namespace_collisions_explicit_sources_are_protected_in_both_ancestor_directions() {
    let directory = Directory::new();
    for (log, source) in [
        ("alternate.yaml/new.log", "alternate.yaml"),
        ("core.log", "core.log.1/alternate.yaml"),
    ] {
        let result = validate_sources(&[directory.0.join(log)], &[directory.0.join(source)]);
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
        assert_eq!(
            result.unwrap_err().to_string(),
            "logging resource validation failed"
        );
    }
}

#[test]
fn directory_namespace_collisions_safe_sibling_directories_remain_accepted_without_effects() {
    let directory = Directory::new();
    let provider = snapshot(Some("core.log-data/rules.txt"), false);
    validate(
        &directory.0,
        &[
            directory.0.join("core.log"),
            directory.0.join("core.logger/new.log"),
            directory.0.join("selected-cache-logs/new.log"),
        ],
        &[&provider],
    )
    .unwrap();
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[test]
fn old_new_log_families_protect_both_generations_file_and_http_provider_paths() {
    let directory = Directory::new();
    for http in [false, true] {
        for suffix in [
            "", ".1", ".1.gz", ".9999", ".9999.gz", ".01", ".01.gz", ".+1", ".+1.gz",
        ] {
            let old_provider = snapshot(Some(&format!("new.log{suffix}")), http);
            let new_provider = snapshot(Some(&format!("old.log{suffix}")), http);
            rejected(
                &directory,
                &[directory.0.join("old.log"), directory.0.join("new.log")],
                &[&old_provider, &new_provider],
            );
            rejected(&directory, &[directory.0.join("old.log")], &[&new_provider]);
            rejected(&directory, &[directory.0.join("new.log")], &[&old_provider]);
        }
    }
}

#[test]
fn implicit_http_cache_uses_the_actual_provider_store_path() {
    let directory = Directory::new();
    let provider = snapshot(Some(""), true);
    let path = crate::provider_store::relative_path(&provider.rule_provider_plans()[0].1).unwrap();
    rejected(&directory, &[directory.0.join(path)], &[&provider]);
}

#[test]
fn zero_and_maximum_usize_backup_numbers_are_not_limited_by_retention_settings() {
    let directory = Directory::new();
    for number in [0, usize::MAX] {
        let provider = snapshot(Some(&format!("core.log.{number}.gz")), false);
        rejected(&directory, &[directory.0.join("core.log")], &[&provider]);
    }
}

#[cfg(unix)]
#[test]
fn dangling_parent_aliases_cannot_be_treated_as_uncreated_plain_directories() {
    use std::os::unix::fs::symlink;
    let directory = Directory::new();
    symlink(
        directory.0.join("missing-target"),
        directory.0.join("alias"),
    )
    .unwrap();
    rejected(
        &directory,
        &[directory.0.join("alias/nested/core.log")],
        &[],
    );
    assert!(!directory.0.join("missing-target").exists());
}

#[test]
fn relative_log_paths_retain_cwd_meaning_instead_of_getting_a_second_run_directory() {
    let cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
    assert_eq!(
        normalized(Path::new("synthetic-relative-log.log")).unwrap(),
        cwd.join("synthetic-relative-log.log")
    );
}

#[test]
fn explicit_configuration_sources_are_protected_against_bases_and_future_backups() {
    let directory = Directory::new();
    let old_log = directory.0.join("old.log");
    let new_log = directory.0.join("new.log");
    for source in [
        "old.log",
        "old.log.01.gz",
        "new.log",
        "new.log.+1",
        "new.log.9999.gz",
    ] {
        let error = validate_sources(
            &[old_log.clone(), new_log.clone()],
            &[directory.0.join(source)],
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "logging resource validation failed");
    }
    validate_sources(&[old_log, new_log], &[directory.0.join("alternate.yaml")]).unwrap();
}

#[cfg(unix)]
#[test]
fn explicit_sources_resolve_parent_aliases_and_existing_inode_aliases() {
    use std::os::unix::fs::symlink;
    let directory = Directory::new();
    fs::create_dir(directory.0.join("real")).unwrap();
    symlink(directory.0.join("real"), directory.0.join("alias")).unwrap();
    assert!(validate_sources(
        &[directory.0.join("real/core.log")],
        &[directory.0.join("alias/core.log.1")]
    )
    .is_err());
    fs::write(directory.0.join("real/core.log"), b"synthetic log").unwrap();
    symlink(
        directory.0.join("real/core.log"),
        directory.0.join("alternate.yaml"),
    )
    .unwrap();
    assert!(validate_sources(
        &[directory.0.join("real/core.log")],
        &[directory.0.join("alternate.yaml")]
    )
    .is_err());
}

#[test]
fn fixed_configuration_selection_fakeip_and_geo_resources_cannot_be_log_bases() {
    let directory = Directory::new();
    let empty = snapshot(None, false);
    for name in [
        "config.yaml",
        "cache.db",
        "selected-cache",
        "fake-ip-cache",
        "Country.mmdb",
        "geoip.db",
        "geoip.metadb",
    ] {
        rejected(&directory, &[directory.0.join(name)], &[&empty]);
    }
    validate(&directory.0, &[directory.0.join("safe.log")], &[&empty]).unwrap();
}

#[test]
fn actual_geoip_alias_spellings_match_the_case_insensitive_loader_on_all_platforms() {
    for alias in ["COUNTRY.MMDB", "GeoIP.DB", "GEOIP.METADB"] {
        let directory = Directory::new();
        fs::write(directory.0.join(alias), b"synthetic GeoIP resource").unwrap();
        rejected(&directory, &[directory.0.join(alias)], &[]);
        assert_eq!(
            fs::read(directory.0.join(alias)).unwrap(),
            b"synthetic GeoIP resource"
        );
    }
}

#[cfg(unix)]
#[test]
fn actual_geoip_alias_symlinks_protect_their_differently_named_inode_targets() {
    use std::os::unix::fs::symlink;
    for alias in ["COUNTRY.MMDB", "GeoIP.DB", "GEOIP.METADB"] {
        let directory = Directory::new();
        let target = directory.0.join("private-geoip-data");
        fs::write(&target, b"synthetic GeoIP data").unwrap();
        symlink(&target, directory.0.join(alias)).unwrap();
        rejected(&directory, std::slice::from_ref(&target), &[]);
        assert_eq!(fs::read(target).unwrap(), b"synthetic GeoIP data");
    }
}

#[test]
fn missing_run_directory_remains_a_read_only_valid_future_location() {
    let directory = Directory::new();
    let missing = directory.0.join("missing-run-directory");
    validate(&missing, &[missing.join("core.log")], &[]).unwrap();
    assert!(!missing.exists());
}

#[test]
fn geoip_alias_enumeration_skips_directories_and_redacts_directory_errors() {
    let directory = Directory::new();
    fs::create_dir(directory.0.join("COUNTRY.MMDB")).unwrap();
    fs::write(directory.0.join("not-a-directory"), b"synthetic file").unwrap();
    validate(&directory.0, &[directory.0.join("core.log")], &[]).unwrap();
    let error = protect_geo_aliases(&[], &directory.0.join("not-a-directory")).unwrap_err();
    assert_eq!(error.to_string(), "logging resource validation failed");
    assert!(!format!("{error:?}").contains("not-a-directory"));
    assert!(!directory.0.join("core.log").exists());
}

#[test]
fn log_families_overlap_in_either_direction_but_identical_bases_are_allowed() {
    let directory = Directory::new();
    let base = directory.0.join("core.log");
    for name in [
        "core.log.1",
        "core.log.01.gz",
        "core.log.+1",
        "core.log.9999.gz",
    ] {
        let backup = directory.0.join(name);
        rejected(&directory, &[base.clone(), backup.clone()], &[]);
        rejected(&directory, &[backup, base.clone()], &[]);
    }
    validate(&directory.0, &[base.clone(), base], &[]).unwrap();
    validate(
        &directory.0,
        &[
            directory.0.join("core.log.1"),
            directory.0.join("core.log.2"),
        ],
        &[],
    )
    .unwrap();
}

#[test]
fn similar_sibling_names_do_not_belong_to_the_rotation_family() {
    let directory = Directory::new();
    for name in [
        "core.logger",
        "core.log.gz",
        "core.log.1.tmp",
        "core.log.-1",
        "core.log.1.gz.tmp",
    ] {
        let provider = snapshot(Some(name), false);
        validate(&directory.0, &[directory.0.join("core.log")], &[&provider]).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn canonical_parent_symlinks_match_openwrt_aliases_and_identical_log_bases() {
    use std::os::unix::fs::symlink;
    let directory = Directory::new();
    fs::create_dir(directory.0.join("real")).unwrap();
    symlink(directory.0.join("real"), directory.0.join("alias")).unwrap();
    let provider = snapshot(Some("alias/core.log.1.gz"), false);
    rejected(
        &directory,
        &[directory.0.join("real/core.log")],
        &[&provider],
    );
    validate(
        &directory.0,
        &[
            directory.0.join("real/core.log"),
            directory.0.join("alias/core.log"),
        ],
        &[],
    )
    .unwrap();
    let safe = snapshot(Some("alias/rules.txt"), false);
    validate(&directory.0, &[directory.0.join("real/core.log")], &[&safe]).unwrap();
}

#[cfg(unix)]
#[test]
fn existing_log_hardlinks_and_protected_file_inode_aliases_are_rejected() {
    use std::os::unix::fs::symlink;
    let directory = Directory::new();
    fs::write(directory.0.join("config.yaml"), b"synthetic fixed resource").unwrap();
    fs::hard_link(
        directory.0.join("config.yaml"),
        directory.0.join("core.log"),
    )
    .unwrap();
    rejected(&directory, &[directory.0.join("core.log")], &[]);
    fs::remove_file(directory.0.join("core.log")).unwrap();
    fs::write(directory.0.join("core.log"), b"synthetic log").unwrap();
    symlink(directory.0.join("core.log"), directory.0.join("log-alias")).unwrap();
    rejected(
        &directory,
        &[directory.0.join("core.log"), directory.0.join("log-alias")],
        &[],
    );
    symlink(directory.0.join("core.log"), directory.0.join("rules.txt")).unwrap();
    let provider = snapshot(Some("rules.txt"), false);
    rejected(&directory, &[directory.0.join("core.log")], &[&provider]);
    fs::hard_link(
        directory.0.join("core.log"),
        directory.0.join("unlisted-alias"),
    )
    .unwrap();
    rejected(&directory, &[directory.0.join("core.log")], &[]);
}

#[test]
fn longest_existing_ancestor_handles_missing_directories_without_creating_them() {
    let directory = Directory::new();
    let provider = snapshot(Some("missing/nested/core.log.9999.gz"), false);
    rejected(
        &directory,
        &[directory.0.join("missing/nested/core.log")],
        &[&provider],
    );
    let safe = snapshot(Some("missing/nested/rules.txt"), true);
    validate(
        &directory.0,
        &[directory.0.join("missing/nested/core.log")],
        &[&safe],
    )
    .unwrap();
    assert!(!directory.0.join("missing").exists());
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[test]
fn active_rotation_directory_is_not_scanned_or_modified() {
    let directory = Directory::new();
    // The sink, not this cross-resource guard, validates existing backups.
    // Inspecting their transient types here would race an active rotator.
    fs::create_dir(directory.0.join("core.log.1")).unwrap();
    validate(&directory.0, &[directory.0.join("core.log")], &[]).unwrap();
    assert!(directory.0.join("core.log.1").is_dir());
    assert!(!directory.0.join("core.log").exists());
}

#[test]
fn existing_dotdot_can_be_canonicalized_but_missing_dotdot_is_rejected_without_effects() {
    let directory = Directory::new();
    fs::create_dir(directory.0.join("real")).unwrap();
    rejected(&directory, &[directory.0.join("real/../config.yaml")], &[]);
    rejected(&directory, &[directory.0.join("missing/../core.log")], &[]);
    assert!(!directory.0.join("missing").exists());
}

#[test]
fn non_directory_parent_errors_are_redacted_and_do_not_create_log_files() {
    let directory = Directory::new();
    fs::write(directory.0.join("private-parent"), b"not a directory").unwrap();
    rejected(
        &directory,
        &[directory.0.join("private-parent/private-log")],
        &[],
    );
    assert_eq!(
        fs::read(directory.0.join("private-parent")).unwrap(),
        b"not a directory"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_ascii_filename_case_aliases_are_conservatively_rejected() {
    let directory = Directory::new();
    let provider = snapshot(Some("CORE.LOG.01.GZ"), false);
    rejected(&directory, &[directory.0.join("core.log")], &[&provider]);
    rejected(&directory, &[directory.0.join("CONFIG.YAML")], &[]);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_names_match_canonical_unicode_and_full_casefold_with_different_byte_lengths() {
    for (left, right) in [
        ("é.log", "e\u{301}.log"),
        ("é.log", "É.log"),
        ("K.log", "K.log"),
        ("straße.log", "STRASSE.log"),
    ] {
        assert!(names_equal(left.as_bytes(), right.as_bytes()));
        assert!(names_equal(right.as_bytes(), left.as_bytes()));
    }
    assert!(!names_equal("é.log".as_bytes(), b"e.log"));
}

#[cfg(target_os = "macos")]
#[test]
fn macos_future_provider_backups_are_protected_before_either_spelling_exists() {
    let directory = Directory::new();
    for (base, source) in [
        ("é.log", "e\u{301}.log.9999.gz"),
        ("é.log", "É.log.01.GZ"),
        ("K.log", "K.log.+1.gz"),
        ("straße.log", "STRASSE.log.1"),
    ] {
        assert!(!directory.0.join(base).exists());
        assert!(!directory.0.join(source).exists());
        let provider = snapshot(Some(source), false);
        rejected(&directory, &[directory.0.join(base)], &[&provider]);
    }
    assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 0);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_existing_unicode_source_and_future_source_family_aliases_are_protected() {
    let directory = Directory::new();
    let source = directory.0.join("e\u{301}.log.1");
    fs::write(&source, b"synthetic source").unwrap();
    let provider = snapshot(Some("e\u{301}.log.1"), false);
    rejected(&directory, &[directory.0.join("É.log")], &[&provider]);
    assert!(validate_sources(
        &[directory.0.join("K.log")],
        &[directory.0.join("K.log.9999.gz")]
    )
    .is_err());
    rejected(
        &directory,
        &[
            directory.0.join("é.log"),
            directory.0.join("E\u{301}.log.01.gz"),
        ],
        &[],
    );
    assert_eq!(fs::read(source).unwrap(), b"synthetic source");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_keeps_normal_case_sensitive_filename_semantics() {
    let directory = Directory::new();
    let provider = snapshot(Some("CORE.LOG.1"), false);
    validate(&directory.0, &[directory.0.join("core.log")], &[&provider]).unwrap();
    assert!(!names_equal("é.log".as_bytes(), "e\u{301}.log".as_bytes()));
    assert!(!names_equal("K.log".as_bytes(), b"K.log"));
    fs::write(directory.0.join("CONFIG.YAML"), b"unrelated uppercase file").unwrap();
    validate(&directory.0, &[directory.0.join("CONFIG.YAML")], &[]).unwrap();
}
