//! Chrono uses TZ/TZif; minimal OpenWrt images may have only /etc/TZ.
use std::fs::File;
use std::io::Read;
use std::path::Path;

use chrono::{DateTime, FixedOffset, Utc};

pub(crate) struct LogClock {
    zone: Option<tz::TimeZone>,
}

impl LogClock {
    pub(crate) fn new() -> Self {
        if cfg!(target_os = "linux") {
            Self::load(
                std::env::var_os("TZ").is_some(),
                Path::new("/etc/localtime"),
                Path::new("/etc/TZ"),
            )
        } else {
            Self { zone: None }
        }
    }

    // Resolve once per structured subscription. Do not mutate process TZ or
    // read files for each event; evaluate cached DST rules at the send time.
    fn load(tz_set: bool, localtime: &Path, posix: &Path) -> Self {
        let zone = (|| {
            if tz_set || localtime.is_file() {
                return None;
            }
            let file = File::open(posix).ok()?;
            if !file.metadata().ok()?.is_file() {
                return None;
            }
            let mut text = String::new();
            file.take(257).read_to_string(&mut text).ok()?;
            if text.len() > 256 {
                return None;
            }
            // Use only the ecosystem POSIX parser, without zoneinfo lookup
            // or interpreting a value in /etc/TZ as another file to open.
            let parser = tz::TimeZoneSettings::new(&[], |_| {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound).into())
            });
            parser.parse_posix_tz(text.trim()).ok()
        })();
        Self { zone }
    }

    pub(crate) fn now(&self) -> String {
        self.at(Utc::now())
    }

    fn at(&self, utc: DateTime<Utc>) -> String {
        if let Some(offset) = self
            .zone
            .as_ref()
            .and_then(|zone| zone.find_local_time_type(utc.timestamp()).ok())
            .and_then(|local| FixedOffset::east_opt(local.ut_offset()))
        {
            return utc.with_timezone(&offset).format("%H:%M:%S").to_string();
        }
        utc.with_timezone(&chrono::Local)
            .format("%H:%M:%S")
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new(text: &[u8]) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "mihomo-log-clock-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            fs::write(path.join("TZ"), text).unwrap();
            Self(path)
        }
        fn clock(&self, tz_set: bool) -> LogClock {
            LogClock::load(tz_set, &self.0.join("localtime"), &self.0.join("TZ"))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn utc(month: u32, day: u32, hour: u32, minute: u32, second: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, month, day, hour, minute, second)
            .unwrap()
    }

    #[test]
    fn openwrt_posix_zone_formats_local_time_and_midnight_without_zoneinfo() {
        let fixture = Fixture::new(b"CST-8\n");
        let clock = fixture.clock(false);
        assert_eq!(clock.at(utc(1, 1, 0, 0, 0)), "08:00:00");
        assert_eq!(clock.at(utc(1, 1, 23, 59, 59)), "07:59:59");
        // Timezone configuration is a subscription snapshot, not per-event IO.
        fs::remove_file(fixture.0.join("TZ")).unwrap();
        assert_eq!(clock.at(utc(1, 2, 1, 0, 0)), "09:00:00");
    }

    #[test]
    fn posix_offsets_preserve_minutes_and_dst_transition_rules() {
        let fixture = Fixture::new(b"NPT-5:45");
        assert_eq!(fixture.clock(false).at(utc(1, 1, 0, 0, 0)), "05:45:00");
        fs::write(fixture.0.join("TZ"), b"EST5EDT,M3.2.0,M11.1.0").unwrap();
        let clock = fixture.clock(false);
        assert_eq!(clock.at(utc(1, 1, 12, 0, 0)), "07:00:00");
        assert_eq!(clock.at(utc(7, 1, 12, 0, 0)), "08:00:00");
        assert_eq!(clock.at(utc(3, 8, 6, 59, 59)), "01:59:59");
        assert_eq!(clock.at(utc(3, 8, 7, 0, 0)), "03:00:00");
    }

    #[test]
    fn explicit_environment_or_existing_localtime_keeps_chrono_precedence() {
        let fixture = Fixture::new(b"NPT-5:45");
        let stamp = utc(1, 1, 0, 0, 0);
        let standard = stamp
            .with_timezone(&chrono::Local)
            .format("%H:%M:%S")
            .to_string();
        assert_eq!(fixture.clock(true).at(stamp), standard);
        fs::write(fixture.0.join("localtime"), b"present").unwrap();
        assert_eq!(fixture.clock(false).at(stamp), standard);
    }

    #[cfg(unix)]
    #[test]
    fn dangling_localtime_symlink_allows_openwrt_fallback() {
        let fixture = Fixture::new(b"NPT-5:45");
        std::os::unix::fs::symlink(fixture.0.join("absent"), fixture.0.join("localtime")).unwrap();
        assert_eq!(fixture.clock(false).at(utc(1, 1, 0, 0, 0)), "05:45:00");
    }

    #[test]
    fn invalid_missing_oversized_and_path_values_use_standard_clock() {
        let fixture = Fixture::new(b"bad timezone");
        let stamp = utc(1, 1, 0, 0, 0);
        let standard = stamp
            .with_timezone(&chrono::Local)
            .format("%H:%M:%S")
            .to_string();
        for text in [
            b"bad timezone".as_slice(),
            b"",
            b":/etc/localtime",
            &[b'A'; 257],
            b"CST-8\0",
        ] {
            fs::write(fixture.0.join("TZ"), text).unwrap();
            assert_eq!(fixture.clock(false).at(stamp), standard);
        }
        fs::remove_file(fixture.0.join("TZ")).unwrap();
        assert_eq!(fixture.clock(false).at(stamp), standard);
    }
}
