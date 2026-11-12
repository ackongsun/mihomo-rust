use std::sync::{mpsc, Arc};
use std::time::{Duration, SystemTime};

use crate::registry::{RegistryLimits, RegistryWriter};
use crate::{compile_inline, Behavior, Error, Limits, ProviderData};

fn classical(rules: &[&str]) -> ProviderData {
    let payload = rules
        .iter()
        .map(|rule| (*rule).to_string())
        .collect::<Vec<_>>();
    compile_inline(Behavior::Classical, &payload, &Limits::default()).unwrap()
}

fn time(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

#[test]
fn publication_generation_changes_only_with_committed_catalogs() {
    let (mut writer, reader) = RegistryWriter::new(1, RegistryLimits::default()).unwrap();
    let initial = reader.pin();
    let first = initial.generation();
    assert!(first > 0);
    assert_eq!(reader.generation(), first);
    assert!(writer.mark_ready().is_err());
    assert!(writer
        .prepare_update(1, classical(&["DOMAIN,bad.test"]), time(1))
        .is_err());
    {
        let _aborted = writer
            .prepare_update(0, classical(&["DOMAIN,aborted.test"]), time(1))
            .unwrap();
        assert_eq!(reader.generation(), first);
    }
    assert_eq!(reader.generation(), first);
    writer
        .prepare_update(0, classical(&["DOMAIN,old.test"]), time(2))
        .unwrap()
        .commit();
    let seeded = reader.pin();
    assert_eq!(seeded.generation(), first + 1);
    assert_eq!(initial.generation(), first);
    writer.mark_ready().unwrap();
    let ready = reader.pin_serving().unwrap();
    assert_eq!(ready.generation(), seeded.generation() + 1);
    writer.mark_ready().unwrap();
    assert_eq!(reader.generation(), ready.generation());
    writer
        .prepare_update(0, classical(&["DOMAIN,new.test"]), time(3))
        .unwrap()
        .commit();
    assert_eq!(reader.generation(), ready.generation() + 1);
    assert_eq!(ready.generation(), first + 2);
}

#[test]
fn empty_catalog_is_ready_and_factory_rejects_invalid_limits_and_counts() {
    let (_writer, reader) = RegistryWriter::new(0, RegistryLimits::default()).unwrap();
    let catalog = reader.pin_serving().unwrap();
    assert!(catalog.is_empty());
    assert_eq!(catalog.len(), 0);
    assert!(catalog.is_ready());
    assert!(!catalog.needs_process());
    assert!(!catalog.needs_geoip());
    assert!(catalog.version(0).is_none());
    assert!(RegistryWriter::new(64, RegistryLimits::default()).is_ok());
    assert!(matches!(
        RegistryWriter::new(65, RegistryLimits::default()),
        Err(Error::Limit(_))
    ));
    let defaults = RegistryLimits::default();
    for limits in [
        RegistryLimits {
            active_bytes: 0,
            ..defaults
        },
        RegistryLimits {
            retained_bytes: 0,
            ..defaults
        },
        RegistryLimits {
            active_bytes: defaults.active_bytes + 1,
            ..defaults
        },
        RegistryLimits {
            retained_bytes: defaults.retained_bytes + 1,
            ..defaults
        },
        RegistryLimits {
            active_bytes: 4096,
            retained_bytes: 2048,
        },
        RegistryLimits {
            active_bytes: 1,
            retained_bytes: 1,
        },
    ] {
        assert!(matches!(
            RegistryWriter::new(0, limits),
            Err(Error::Limit(_))
        ));
    }
}

#[test]
fn bootstrap_pins_see_seeds_but_only_complete_catalogs_can_serve() {
    let (mut writer, reader) = RegistryWriter::new(2, RegistryLimits::default()).unwrap();
    let initial = reader.pin();
    assert!(!initial.is_ready());
    assert!(matches!(reader.pin_serving(), Err(Error::Invalid(_))));
    writer
        .prepare_update(0, classical(&["PROCESS-NAME,worker"]), time(1))
        .unwrap()
        .commit();
    let seeded = reader.pin();
    assert!(seeded.version(0).is_some());
    assert!(seeded.version(1).is_none());
    assert!(seeded.needs_process());
    assert!(!seeded.needs_geoip());
    assert!(!seeded.is_ready());
    assert!(matches!(writer.mark_ready(), Err(Error::Invalid(_))));
    assert!(Arc::ptr_eq(&seeded, &reader.pin()));
    assert!(matches!(reader.pin_serving(), Err(Error::Invalid(_))));
    writer
        .prepare_update(1, classical(&["GEOIP,CN"]), time(2))
        .unwrap()
        .commit();
    writer.mark_ready().unwrap();
    let serving = reader.pin_serving().unwrap();
    assert!(serving.is_ready());
    assert!(serving.needs_process());
    assert!(serving.needs_geoip());
    assert_eq!(serving.version(0).unwrap().updated_at(), time(1));
    assert_eq!(serving.version(1).unwrap().updated_at(), time(2));
    assert!(initial.version(0).is_none());
    assert!(!seeded.is_ready());
    assert!(seeded.version(1).is_none());
    let ready_pointer = reader.pin();
    writer.mark_ready().unwrap();
    assert!(Arc::ptr_eq(&ready_pointer, &reader.pin()));
}

#[test]
fn prepare_and_drop_preserve_current_data_timestamp_and_budget() {
    let (mut writer, reader) = RegistryWriter::new(1, RegistryLimits::default()).unwrap();
    writer
        .prepare_update(0, classical(&["DOMAIN,old.test"]), time(1))
        .unwrap()
        .commit();
    writer.mark_ready().unwrap();
    let before = reader.pin_serving().unwrap();
    let retained = reader.retained_bytes();
    {
        let _candidate = writer
            .prepare_update(0, classical(&["PROCESS-NAME,new"]), time(2))
            .unwrap();
        assert!(reader.retained_bytes() > retained);
        let current = reader.pin_serving().unwrap();
        assert!(Arc::ptr_eq(&before, &current));
        assert!(!current.needs_process());
        assert_eq!(current.version(0).unwrap().updated_at(), time(1));
    }
    assert_eq!(reader.retained_bytes(), retained);
    assert!(Arc::ptr_eq(&before, &reader.pin_serving().unwrap()));
    assert!(writer
        .prepare_update(1, classical(&["DOMAIN,new.test"]), time(3))
        .is_err());
    assert_eq!(reader.retained_bytes(), retained);
}

#[test]
fn commit_replaces_data_and_flags_together_while_old_flow_pin_stays_stable() {
    let (mut writer, reader) = RegistryWriter::new(2, RegistryLimits::default()).unwrap();
    writer
        .prepare_update(0, classical(&["PROCESS-NAME,old"]), time(1))
        .unwrap()
        .commit();
    writer
        .prepare_update(1, classical(&["GEOIP,CN"]), time(2))
        .unwrap()
        .commit();
    writer.mark_ready().unwrap();
    let old = reader.pin_serving().unwrap();
    let clone = reader.clone();
    writer
        .prepare_update(0, classical(&["DOMAIN,new.test"]), time(3))
        .unwrap()
        .commit();
    let new = clone.pin_serving().unwrap();
    assert!(!Arc::ptr_eq(&old, &new));
    assert!(old.needs_process());
    assert!(!new.needs_process());
    assert!(old.needs_geoip() && new.needs_geoip());
    assert!(old.version(0).unwrap().data().needs_process());
    assert!(!new.version(0).unwrap().data().needs_process());
    assert_eq!(old.version(0).unwrap().updated_at(), time(1));
    assert_eq!(new.version(0).unwrap().updated_at(), time(3));
    assert!(std::ptr::eq(
        old.version(1).unwrap(),
        new.version(1).unwrap()
    ));
    assert!(new.version(2).is_none());
}

#[test]
fn active_storage_limit_rejects_candidate_without_changing_current_generation() {
    let limits = RegistryLimits {
        active_bytes: 4096,
        retained_bytes: 8192,
    };
    let (mut writer, reader) = RegistryWriter::new(1, limits).unwrap();
    writer
        .prepare_update(0, classical(&["DOMAIN,old.test"]), time(1))
        .unwrap()
        .commit();
    writer.mark_ready().unwrap();
    let old = reader.pin_serving().unwrap();
    let retained = reader.retained_bytes();
    let payload = std::iter::repeat_n("DOMAIN,new.test", 128).collect::<Vec<_>>();
    assert!(matches!(
        writer.prepare_update(0, classical(&payload), time(2)),
        Err(Error::Limit(_))
    ));
    assert!(Arc::ptr_eq(&old, &reader.pin_serving().unwrap()));
    assert_eq!(reader.retained_bytes(), retained);
    assert_eq!(old.version(0).unwrap().updated_at(), time(1));
}

#[test]
fn retained_pins_exhaust_quota_and_last_pin_release_allows_a_new_update() {
    let limits = RegistryLimits {
        active_bytes: 4096,
        retained_bytes: 8192,
    };
    let (mut writer, reader) = RegistryWriter::new(1, limits).unwrap();
    writer
        .prepare_update(0, classical(&["PROCESS-NAME,worker"]), time(1))
        .unwrap()
        .commit();
    writer.mark_ready().unwrap();
    let mut pins = Vec::new();
    let mut exhausted = false;
    for generation in 2..100 {
        pins.push(reader.pin_serving().unwrap());
        let result = writer.prepare_update(0, classical(&["DOMAIN,next.test"]), time(generation));
        match result {
            Ok(candidate) => candidate.commit(),
            Err(Error::Limit(_)) => {
                exhausted = true;
                break;
            }
            Err(error) => panic!("unexpected update failure: {error}"),
        }
        assert!(reader.retained_bytes() <= limits.retained_bytes);
    }
    assert!(exhausted, "retained generations must consume bounded quota");
    let full = reader.retained_bytes();
    let current = reader.pin_serving().unwrap();
    let timestamp = current.version(0).unwrap().updated_at();
    assert!(matches!(
        writer.prepare_update(0, classical(&["DOMAIN,rejected.test"]), time(200)),
        Err(Error::Limit(_))
    ));
    assert!(Arc::ptr_eq(&current, &reader.pin_serving().unwrap()));
    assert_eq!(reader.retained_bytes(), full);
    assert_eq!(current.version(0).unwrap().updated_at(), timestamp);
    pins.clear();
    assert!(reader.retained_bytes() < full);
    writer
        .prepare_update(0, classical(&["DOMAIN,recovered.test"]), time(201))
        .unwrap()
        .commit();
    assert_eq!(
        reader
            .pin_serving()
            .unwrap()
            .version(0)
            .unwrap()
            .updated_at(),
        time(201)
    );
    assert_eq!(current.version(0).unwrap().updated_at(), timestamp);
    assert!(reader.retained_bytes() <= limits.retained_bytes);
}

#[test]
fn catalog_allocations_are_charged_even_when_versions_are_shared() {
    let (mut writer, reader) = RegistryWriter::new(1, RegistryLimits::default()).unwrap();
    writer
        .prepare_update(0, classical(&["DOMAIN,a.test"]), time(1))
        .unwrap()
        .commit();
    let unready = reader.pin();
    let before = reader.retained_bytes();
    writer.mark_ready().unwrap();
    let after = reader.retained_bytes();
    assert!(after > before);
    let ready = reader.pin_serving().unwrap();
    assert!(std::ptr::eq(
        unready.version(0).unwrap(),
        ready.version(0).unwrap()
    ));
    drop(unready);
    assert_eq!(reader.retained_bytes(), before);
    let before_clone = reader.retained_bytes();
    let clone = reader.clone();
    let pin = clone.pin_serving().unwrap();
    assert_eq!(reader.retained_bytes(), before_clone);
    assert!(Arc::ptr_eq(&ready, &pin));
}

#[test]
fn read_pins_survive_writer_and_reader_owners_being_dropped() {
    let (mut writer, reader) = RegistryWriter::new(1, RegistryLimits::default()).unwrap();
    writer
        .prepare_update(0, classical(&["DOMAIN,a.test"]), time(7))
        .unwrap()
        .commit();
    writer.mark_ready().unwrap();
    let pin = reader.pin_serving().unwrap();
    drop(writer);
    drop(reader);
    assert!(pin.is_ready());
    assert_eq!(pin.version(0).unwrap().updated_at(), time(7));
    assert_eq!(pin.version(0).unwrap().data().rule_count(), 1);
}

#[test]
fn concurrent_reader_observes_one_complete_generation_and_keeps_its_previous_pin() {
    let (mut writer, reader) = RegistryWriter::new(1, RegistryLimits::default()).unwrap();
    writer
        .prepare_update(0, classical(&["DOMAIN,initial.test"]), time(0))
        .unwrap()
        .commit();
    writer.mark_ready().unwrap();
    let (pinned, receive_pin) = mpsc::sync_channel(1);
    let (published, receive_publication) = mpsc::sync_channel(1);
    let thread = std::thread::spawn(move || {
        for generation in 1..=32 {
            let old = reader.pin_serving().unwrap();
            pinned.send(generation).unwrap();
            assert_eq!(
                receive_publication
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap(),
                generation
            );
            let new = reader.pin_serving().unwrap();
            for (pin, expected) in [(&old, generation - 1), (&new, generation)] {
                assert!(pin.is_ready());
                assert_eq!(pin.version(0).unwrap().updated_at(), time(expected));
                assert_eq!(pin.needs_process(), expected % 2 == 1);
                assert_eq!(
                    pin.version(0).unwrap().data().needs_process(),
                    expected % 2 == 1
                );
            }
        }
    });
    for generation in 1..=32 {
        assert_eq!(
            receive_pin.recv_timeout(Duration::from_secs(5)).unwrap(),
            generation
        );
        let data = if generation % 2 == 1 {
            classical(&["PROCESS-NAME,worker"])
        } else {
            classical(&["DOMAIN,next.test"])
        };
        writer
            .prepare_update(0, data, time(generation))
            .unwrap()
            .commit();
        published.send(generation).unwrap();
    }
    thread.join().unwrap();
}
