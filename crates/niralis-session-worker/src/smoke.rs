#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum RealGraphicalSmokeGuardError {
    #[error("real graphical smoke requires NIRALIS_ALLOW_REAL_GRAPHICAL_SESSION=1")]
    NotAuthorized,
    #[error("real graphical smoke session id is not explicitly selected")]
    WrongSession,
    #[error("real graphical smoke watchdog is invalid")]
    InvalidWatchdog,
}

pub fn authorize_real_graphical_smoke(
    session_id: &str,
    configured_session_id: &str,
) -> Result<std::time::Duration, RealGraphicalSmokeGuardError> {
    if std::env::var("NIRALIS_ALLOW_REAL_GRAPHICAL_SESSION")
        .ok()
        .as_deref()
        != Some("1")
    {
        return Err(RealGraphicalSmokeGuardError::NotAuthorized);
    }
    // Traditional requests carry the configured desktop-entry id; TP
    // requests carry the randomized public catalog id. The operator
    // authorizes by configured name, so accept either exact identity
    // of this validated session — never a prefix or pattern.
    let selected = std::env::var("NIRALIS_REAL_GRAPHICAL_SESSION").ok();
    let matches = selected.as_deref() == Some(session_id)
        || (!configured_session_id.is_empty()
            && selected.as_deref() == Some(configured_session_id));
    if !matches {
        return Err(RealGraphicalSmokeGuardError::WrongSession);
    }
    let seconds = std::env::var("NIRALIS_REAL_GRAPHICAL_SMOKE_MAX_SECONDS")
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .map_err(|_| RealGraphicalSmokeGuardError::InvalidWatchdog)
        })
        .transpose()?
        .unwrap_or(300);
    if !(1..=3600).contains(&seconds) {
        return Err(RealGraphicalSmokeGuardError::InvalidWatchdog);
    }
    Ok(std::time::Duration::from_secs(seconds))
}

/// Desktop-entry stem of the validated plan source path: the configured
/// session id (TP requests carry the public catalog id instead).
pub(crate) fn configured_session_id(source_path: &[u8]) -> String {
    use std::os::unix::ffi::OsStringExt;
    std::path::PathBuf::from(std::ffi::OsString::from_vec(source_path.to_vec()))
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("")
        .to_owned()
}

pub fn authorize_real_graphical_smoke_for_runtime(
    session_id: &str,
    configured_session_id: &str,
) -> Result<std::time::Duration, RealGraphicalSmokeGuardError> {
    if cfg!(test) {
        Ok(std::time::Duration::from_secs(300))
    } else {
        authorize_real_graphical_smoke(session_id, configured_session_id)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn smoke_guard_accepts_exact_configured_or_public_identity_only() {
        std::env::remove_var("NIRALIS_ALLOW_REAL_GRAPHICAL_SESSION");
        std::env::remove_var("NIRALIS_REAL_GRAPHICAL_SESSION");
        assert!(super::authorize_real_graphical_smoke("niri", "niri").is_err());
        std::env::set_var("NIRALIS_ALLOW_REAL_GRAPHICAL_SESSION", "1");
        std::env::set_var("NIRALIS_REAL_GRAPHICAL_SESSION", "niri");
        // Traditional: session_id is the configured name itself.
        assert!(super::authorize_real_graphical_smoke("niri", "niri").is_ok());
        // TrustedProfile: session_id is the public randomized id; the
        // operator still authorizes by configured name.
        assert!(super::authorize_real_graphical_smoke("a60e2e77", "niri").is_ok());
        // Any other session, empty configured id, or prefix is refused.
        assert!(super::authorize_real_graphical_smoke("a60e2e77", "other").is_err());
        assert!(super::authorize_real_graphical_smoke("a60e2e77", "").is_err());
        assert!(super::authorize_real_graphical_smoke("nir", "nir").is_err());
        std::env::remove_var("NIRALIS_ALLOW_REAL_GRAPHICAL_SESSION");
        std::env::remove_var("NIRALIS_REAL_GRAPHICAL_SESSION");
    }
}
