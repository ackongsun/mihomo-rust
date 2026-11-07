use thiserror::Error;

/// Errors returned by [`BoundedBuffer`] operations. Every append/commit/consume
/// performs an explicit capacity check so backpressure keeps memory within budget
/// instead of growing implicitly.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum BufferError {
    #[error("append of {requested} bytes exceeds remaining capacity {capacity}")]
    InsufficientCapacity { requested: usize, capacity: usize },
    #[error("commit of {requested} bytes exceeds writable tail {tail}")]
    CommitBeyondTail { requested: usize, tail: usize },
    #[error("consume of {requested} bytes exceeds readable {readable}")]
    ConsumeBeyondReadable { requested: usize, readable: usize },
}

/// Fixed-capacity heap byte buffer that never grows after construction.
///
/// Mirrors the mihomo-cpp `BoundedBuffer`: capacity is reserved once, callers can
/// read directly into the mutable tail (zero-copy), and `append`/`commit`/`consume`
/// always validate against capacity. When fully drained the cursors reset so tail
/// capacity is reusable without reallocation.
#[derive(Debug)]
pub struct BoundedBuffer {
    data: Box<[u8]>,
    start: usize,
    end: usize,
}

impl BoundedBuffer {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            data: vec![0u8; capacity].into_boxed_slice(),
            start: 0,
            end: 0,
        }
    }

    /// Total fixed capacity in bytes.
    pub fn capacity(&self) -> usize {
        self.data.len()
    }

    /// Number of not-yet-consumed (readable) bytes.
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Physically writable bytes at the tail without compaction.
    pub fn writable_tail(&self) -> usize {
        self.data.len() - self.end
    }

    /// Readable slice of buffered, not-yet-consumed bytes.
    pub fn readable(&self) -> &[u8] {
        &self.data[self.start..self.end]
    }

    /// Mutable tail slice for zero-copy read-into-buffer. Fill it, then call
    /// [`BoundedBuffer::commit`] with the number of bytes actually written.
    pub fn tail_mut(&mut self) -> &mut [u8] {
        &mut self.data[self.end..]
    }

    /// Advance the write cursor by `n` after filling `n` bytes of [`Self::tail_mut`].
    pub fn commit(&mut self, n: usize) -> Result<(), BufferError> {
        let tail = self.writable_tail();
        if n > tail {
            return Err(BufferError::CommitBeyondTail { requested: n, tail });
        }
        self.end += n;
        Ok(())
    }

    /// Copy `bytes` into the buffer, refusing to grow.
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), BufferError> {
        let capacity = self.writable_tail();
        if bytes.len() > capacity {
            return Err(BufferError::InsufficientCapacity {
                requested: bytes.len(),
                capacity,
            });
        }
        self.data[self.end..self.end + bytes.len()].copy_from_slice(bytes);
        self.end += bytes.len();
        Ok(())
    }

    /// Drop `n` already-consumed bytes from the front. Resets cursors when the
    /// buffer becomes empty so the full capacity is writable again.
    pub fn consume(&mut self, n: usize) -> Result<(), BufferError> {
        let readable = self.len();
        if n > readable {
            return Err(BufferError::ConsumeBeyondReadable {
                requested: n,
                readable,
            });
        }
        self.start += n;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        Ok(())
    }

    /// Move unread bytes to the front to reclaim tail capacity.
    ///
    /// Callers must not compact while an outbound holds a stable upload prefix
    /// across a WANT retry; see ARCHITECTURE.md for the address-stability rule.
    pub fn compact(&mut self) {
        if self.start == 0 {
            return;
        }
        let len = self.len();
        self.data.copy_within(self.start..self.end, 0);
        self.start = 0;
        self.end = len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_buffer_is_empty_with_full_capacity() {
        let buf = BoundedBuffer::with_capacity(16);
        assert_eq!(buf.capacity(), 16);
        assert!(buf.is_empty());
        assert_eq!(buf.len(), 0);
        assert_eq!(buf.writable_tail(), 16);
    }

    #[test]
    fn append_then_read_then_consume() {
        let mut buf = BoundedBuffer::with_capacity(8);
        buf.append(b"abc").unwrap();
        buf.append(b"de").unwrap();
        assert_eq!(buf.readable(), b"abcde");
        assert_eq!(buf.len(), 5);
        assert_eq!(buf.writable_tail(), 3);

        buf.consume(2).unwrap();
        assert_eq!(buf.readable(), b"cde");
    }

    #[test]
    fn append_beyond_capacity_is_rejected_without_mutation() {
        let mut buf = BoundedBuffer::with_capacity(4);
        buf.append(b"abcd").unwrap();
        let err = buf.append(b"e").unwrap_err();
        assert_eq!(
            err,
            BufferError::InsufficientCapacity {
                requested: 1,
                capacity: 0
            }
        );
        assert_eq!(buf.readable(), b"abcd");
    }

    #[test]
    fn zero_copy_write_via_tail_mut_and_commit() {
        let mut buf = BoundedBuffer::with_capacity(8);
        {
            let tail = buf.tail_mut();
            tail[..3].copy_from_slice(b"xyz");
        }
        buf.commit(3).unwrap();
        assert_eq!(buf.readable(), b"xyz");

        let err = buf.commit(6).unwrap_err();
        assert_eq!(
            err,
            BufferError::CommitBeyondTail {
                requested: 6,
                tail: 5
            }
        );
        assert_eq!(buf.len(), 3);
    }

    #[test]
    fn consume_beyond_readable_is_rejected() {
        let mut buf = BoundedBuffer::with_capacity(4);
        buf.append(b"ab").unwrap();
        let err = buf.consume(3).unwrap_err();
        assert_eq!(
            err,
            BufferError::ConsumeBeyondReadable {
                requested: 3,
                readable: 2
            }
        );
    }

    #[test]
    fn full_drain_resets_cursors_to_reclaim_capacity() {
        let mut buf = BoundedBuffer::with_capacity(4);
        buf.append(b"abcd").unwrap();
        assert_eq!(buf.writable_tail(), 0);
        buf.consume(4).unwrap();
        assert!(buf.is_empty());
        // After reset the whole capacity is writable again without compaction.
        assert_eq!(buf.writable_tail(), 4);
        buf.append(b"wxyz").unwrap();
        assert_eq!(buf.readable(), b"wxyz");
    }

    #[test]
    fn compact_reclaims_tail_capacity() {
        let mut buf = BoundedBuffer::with_capacity(8);
        buf.append(b"abcdef").unwrap();
        buf.consume(4).unwrap();
        // 2 readable bytes stuck mid-buffer; only 2 tail bytes writable.
        assert_eq!(buf.readable(), b"ef");
        assert_eq!(buf.writable_tail(), 2);

        buf.compact();
        assert_eq!(buf.readable(), b"ef");
        assert_eq!(buf.writable_tail(), 6);

        buf.append(b"ghij").unwrap();
        assert_eq!(buf.readable(), b"efghij");
    }

    #[test]
    fn compact_is_noop_when_already_aligned() {
        let mut buf = BoundedBuffer::with_capacity(4);
        buf.append(b"ab").unwrap();
        buf.compact();
        assert_eq!(buf.readable(), b"ab");
    }
}
