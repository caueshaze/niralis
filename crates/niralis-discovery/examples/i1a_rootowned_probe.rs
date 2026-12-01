//! Explicit guest-only capture probe. It never launches a session or contacts PAM.
use std::path::PathBuf;

use niralis_discovery::{SessionCatalog, SessionDiscoveryConfig};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Lab-only proof that runcon reached the requested process context. A
    // diagnostic read failure is explicit but does not alter capture logic.
    let process_context = std::fs::read("/proc/self/attr/current")
        .map(|context| {
            String::from_utf8_lossy(&context)
                .trim_end_matches('\0')
                .to_owned()
        })
        .unwrap_or_else(|error| format!("unavailable:{error}"));
    println!("probe_context={process_context}");

    let mut args = std::env::args_os().skip(1);
    let desktop_dir = PathBuf::from(args.next().ok_or("missing desktop directory")?);
    let profile = PathBuf::from(args.next().ok_or("missing profile path")?);
    if args.next().is_some() {
        return Err("unexpected argument".into());
    }
    let config = SessionDiscoveryConfig {
        wayland_dirs: vec![desktop_dir],
        ..Default::default()
    };
    let mut catalog = SessionCatalog::load(&config)?;
    if catalog.entries().len() != 1 {
        return Err("expected exactly one desktop entry".into());
    }
    let session = catalog.entries()[0].session_id;
    let id = catalog.register_trusted_profile(session, &profile)?;
    let selection = catalog.select_trusted_profile(session, &id)?;
    let prepared = catalog.prepare_trusted_profile(&selection)?;
    let selected = prepared
        .profile()
        .ok_or("profile missing from prepared result")?;
    println!("profile_id={}", selected.id());
    println!("profile_sha256={}", hex(selected.digest()));
    println!("executable={}", selected.executable().display());
    println!("executable_sha256={}", hex(selected.executable_digest()));
    Ok(())
}
