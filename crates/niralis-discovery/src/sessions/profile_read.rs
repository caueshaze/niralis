//! Bounded chunked read; the caller separately checks metadata and lease.
use crate::DiscoveryError;
use std::io::Read;
use std::time::Instant;

pub(super) fn read_bounded(
    reader: impl Read,
    expected: usize,
    deadline: Instant,
    intact: impl Fn() -> bool,
) -> Result<Vec<u8>, DiscoveryError> {
    let fail = || DiscoveryError::SessionSelectionChanged;
    let limit = expected.checked_add(1).ok_or_else(fail)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(limit).map_err(|_| fail())?;
    let mut reader = reader.take(limit as u64);
    let mut chunk = [0u8; 65536];
    loop {
        if Instant::now() >= deadline || !intact() {
            return Err(fail());
        }
        let n = reader.read(&mut chunk).map_err(|_| fail())?;
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    if bytes.len() != expected || Instant::now() >= deadline || !intact() {
        return Err(fail());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    struct ErrorReader;
    impl Read for ErrorReader {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("injected read failure"))
        }
    }

    #[test]
    fn exact_length_error_growth_short_read_and_timeout() {
        let deadline = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            read_bounded(&b"abc"[..], 3, deadline, || true).unwrap(),
            b"abc"
        );
        assert!(read_bounded(&b"abcd"[..], 3, deadline, || true).is_err());
        assert!(read_bounded(&b"ab"[..], 3, deadline, || true).is_err());
        assert!(read_bounded(ErrorReader, 3, deadline, || true).is_err());
        assert!(read_bounded(&b"abc"[..], 3, Instant::now(), || true).is_err());
        assert!(read_bounded(&b"abc"[..], 3, deadline, || false).is_err());
    }

    #[test]
    fn broken_integrity_between_chunks_discards_the_capture() {
        use std::cell::Cell;
        struct BreakAfterChunk<'a>(&'a Cell<bool>);
        impl Read for BreakAfterChunk<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                buffer[0] = b'x';
                self.0.set(false);
                Ok(1)
            }
        }
        let intact = Cell::new(true);
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(read_bounded(BreakAfterChunk(&intact), 2, deadline, || intact.get()).is_err());
    }
}
