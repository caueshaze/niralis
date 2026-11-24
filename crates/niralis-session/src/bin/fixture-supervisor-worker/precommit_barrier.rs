use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

pub(super) fn wait() -> Result<(), ()> {
    if std::env::var_os("NIRALIS_FIXTURE_PRECOMMIT_BARRIER").is_some() {
        let path = std::env::var_os("NIRALIS_SUPERVISOR_FIXTURE_SOCKET").ok_or(())?;
        let mut report = UnixStream::connect(path).map_err(|_| ())?;
        writeln!(report, "{}", std::process::id()).map_err(|_| ())?;
        let mut release = [0u8; 1];
        report.read_exact(&mut release).map_err(|_| ())?;
    }
    Ok(())
}
