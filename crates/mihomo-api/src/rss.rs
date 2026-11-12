//! Small platform RSS probe. Linux uses the kernel's fixed-size statm view;
//! Darwin uses Mach resident_size. Both library results are already bytes.
use std::io;

pub(super) fn resident_bytes() -> io::Result<u64> {
    memory_stats::memory_stats()
        .and_then(|stats| u64::try_from(stats.physical_mem).ok())
        .filter(|bytes| *bytes != 0)
        .ok_or_else(|| io::Error::other("cannot sample process resident memory"))
}
