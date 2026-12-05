//! Isolated owner candidate. No daemon route enables it or releases a seat.
//! Its only inherited channels carry bytes. Listener/capture are created after
//! exec, descriptor sanitation and effective-policy verification.
use std::io;
mod bootstrap;
mod client;
mod runtime;
pub use client::OwnedCapture;

pub fn run(parent: u32) -> io::Result<()> {
    let bootstrap = bootstrap::Bootstrap::establish(parent)?;
    runtime::run(bootstrap)
}

#[cfg(feature = "supervisor-test-fixtures")]
mod fixtures;
#[cfg(feature = "supervisor-test-fixtures")]
pub use fixtures::run_fixture;
