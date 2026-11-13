use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Barrier,
};

use mihomo_config::{parse_config_str, LogLevel};

use crate::{ControlState, RoutingMode, RuntimeSnapshot};

fn snapshot(yaml: &str) -> RuntimeSnapshot {
    RuntimeSnapshot::from_config(&parse_config_str(yaml).unwrap()).unwrap()
}

#[test]
fn initial_control_defaults_and_each_configured_level_and_mode() {
    assert_eq!(
        snapshot("{}").control_state(),
        ControlState {
            mode: RoutingMode::Rule,
            log_level: LogLevel::Info
        }
    );
    for mode in [RoutingMode::Rule, RoutingMode::Direct, RoutingMode::Global] {
        for level in [
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warning,
            LogLevel::Error,
            LogLevel::Silent,
        ] {
            let state = snapshot(&format!(
                "mode: {}\nlog: {{log-level: {}}}",
                mode.as_str(),
                level.as_str()
            ));
            assert_eq!(
                state.control_state(),
                ControlState {
                    mode,
                    log_level: level
                }
            );
        }
    }
}

#[test]
fn partial_patch_and_mode_setters_preserve_other_field_and_report_noops() {
    let state = snapshot("{}");
    assert!(!state.patch_control(None, None));
    assert!(!state.patch_control(Some(RoutingMode::Rule), Some(LogLevel::Info)));
    assert!(state.patch_control(None, Some(LogLevel::Silent)));
    assert_eq!(state.mode(), RoutingMode::Rule);
    state.set_mode(RoutingMode::Direct);
    assert_eq!(
        state.control_state(),
        ControlState {
            mode: RoutingMode::Direct,
            log_level: LogLevel::Silent
        }
    );
    assert!(!state.set_mode_if_changed(RoutingMode::Direct));
    assert!(state.set_mode_if_changed(RoutingMode::Global));
    assert_eq!(state.control_state().log_level, LogLevel::Silent);
    assert!(state.patch_control(None, Some(LogLevel::Debug)));
    assert_eq!(state.mode(), RoutingMode::Global);
    assert!(!state.patch_control(None, Some(LogLevel::Debug)));
    assert!(state.patch_control(Some(RoutingMode::Rule), Some(LogLevel::Warning)));
    assert_eq!(
        state.control_state(),
        ControlState {
            mode: RoutingMode::Rule,
            log_level: LogLevel::Warning
        }
    );
}

#[test]
fn concurrent_partial_cas_updates_never_lose_the_other_field() {
    let state = Arc::new(snapshot("{}"));
    let barrier = Arc::new(Barrier::new(3));
    let mut preserved = true;
    std::thread::scope(|scope| {
        for mode_writer in [true, false] {
            let state = state.clone();
            let barrier = barrier.clone();
            scope.spawn(move || {
                for _ in 0..128 {
                    barrier.wait();
                    if mode_writer {
                        state.patch_control(Some(RoutingMode::Global), None);
                    } else {
                        state.patch_control(None, Some(LogLevel::Silent));
                    }
                    barrier.wait();
                }
            });
        }
        for _ in 0..128 {
            state.patch_control(Some(RoutingMode::Rule), Some(LogLevel::Info));
            barrier.wait();
            barrier.wait();
            preserved &= state.control_state()
                == ControlState {
                    mode: RoutingMode::Global,
                    log_level: LogLevel::Silent,
                };
        }
    });
    assert!(preserved);
}

#[test]
fn paired_patch_is_observed_by_one_load_without_mixed_fields() {
    let state = snapshot("log-level: debug");
    let ready = Barrier::new(2);
    let finished = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            ready.wait();
            for _ in 0..10_000 {
                state.patch_control(Some(RoutingMode::Global), Some(LogLevel::Silent));
                state.patch_control(Some(RoutingMode::Rule), Some(LogLevel::Debug));
            }
            finished.store(true, Ordering::Release);
        });
        ready.wait();
        while !finished.load(Ordering::Acquire) {
            let current = state.control_state();
            assert!(
                current
                    == ControlState {
                        mode: RoutingMode::Rule,
                        log_level: LogLevel::Debug
                    }
                    || current
                        == ControlState {
                            mode: RoutingMode::Global,
                            log_level: LogLevel::Silent
                        }
            );
        }
    });
}
