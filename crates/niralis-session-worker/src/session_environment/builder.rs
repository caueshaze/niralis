use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

pub(crate) fn safe_locale_entries(values: &[(String, String)]) -> Result<Vec<(String, String)>, SessionEnvironmentError> {
    let mut locale = values.to_vec();
    locale.sort_by(|left, right| left.0.cmp(&right.0));
    if locale.iter().any(|(key, value)| !(key == "LANG" || key == "LANGUAGE" || key.starts_with("LC_")) || key.len() > 64 || value.is_empty() || value.len() > 256 || key.as_bytes().contains(&0) || value.as_bytes().contains(&0) || value.bytes().any(|byte| byte.is_ascii_control())) { return Err(SessionEnvironmentError::InvalidValue); }
    if locale.windows(2).any(|pair| pair[0].0 == pair[1].0) { return Err(SessionEnvironmentError::InvalidKey); }
    Ok(locale)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_session_environment(identity: &crate::UnixIdentity, runtime_dir: &Path, session_type: &str, session_class: &str, desktop_session: &str, session_id: &str, seat: &str, vtnr: u32, pam_locale: &[(String, String)]) -> Result<SessionEnvironment, SessionEnvironmentError> {
    const SESSION_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
    let home = identity.home.to_str().filter(|value| Path::new(value).is_absolute()).ok_or(SessionEnvironmentError::InvalidValue)?;
    validate_home_directory(Path::new(home), identity.uid)?;
    let shell = identity.shell.to_str().filter(|value| Path::new(value).is_absolute()).ok_or(SessionEnvironmentError::InvalidValue)?;
    let runtime_dir = runtime_dir.to_str().filter(|value| Path::new(value).is_absolute()).ok_or(SessionEnvironmentError::InvalidValue)?;
    if identity.username.is_empty() || desktop_session.is_empty() || session_id.is_empty() || seat.is_empty() || vtnr == 0 || session_type != "wayland" || session_class != "user" { return Err(SessionEnvironmentError::InvalidValue); }
    let mut entries = vec![
        ("HOME".to_owned(), home.to_owned()), ("USER".to_owned(), identity.username.clone()), ("LOGNAME".to_owned(), identity.username.clone()), ("SHELL".to_owned(), shell.to_owned()), ("PATH".to_owned(), SESSION_PATH.to_owned()), ("XDG_RUNTIME_DIR".to_owned(), runtime_dir.to_owned()), ("XDG_SESSION_TYPE".to_owned(), session_type.to_owned()), ("XDG_SESSION_CLASS".to_owned(), session_class.to_owned()), ("XDG_SESSION_DESKTOP".to_owned(), desktop_session.to_owned()), ("XDG_CURRENT_DESKTOP".to_owned(), desktop_session.to_owned()), ("DESKTOP_SESSION".to_owned(), desktop_session.to_owned()), ("XDG_SESSION_ID".to_owned(), session_id.to_owned()), ("XDG_SEAT".to_owned(), seat.to_owned()), ("XDG_VTNR".to_owned(), vtnr.to_string()),
    ];
    if let Some(address) = validated_user_bus_address(Path::new(runtime_dir)) { entries.push(("DBUS_SESSION_BUS_ADDRESS".to_owned(), address)); }
    entries.extend(safe_locale_entries(pam_locale)?);
    SessionEnvironment::new(entries)
}

pub(crate) fn desktop_session_from_source(source: &Path) -> Result<String, SessionEnvironmentError> {
    let value = source.file_stem().and_then(|stem| stem.to_str()).filter(|value| !value.is_empty() && value.len() <= 128).filter(|value| value.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))).ok_or(SessionEnvironmentError::InvalidValue)?;
    Ok(value.to_owned())
}

pub(crate) fn validated_user_bus_address(runtime_dir: &Path) -> Option<String> {
    let bus = runtime_dir.join("bus");
    let metadata = std::fs::symlink_metadata(bus).ok()?;
    metadata.file_type().is_socket().then(|| format!("unix:path={}", runtime_dir.join("bus").display()))
}

fn validate_home_directory(path: &Path, uid: u32) -> Result<(), SessionEnvironmentError> {
    let link = std::fs::symlink_metadata(path).map_err(|_| SessionEnvironmentError::InvalidValue)?;
    if link.file_type().is_symlink() || !link.is_dir() { return Err(SessionEnvironmentError::InvalidValue); }
    if std::fs::canonicalize(path).map_err(|_| SessionEnvironmentError::InvalidValue)? != path { return Err(SessionEnvironmentError::InvalidValue); }
    let metadata = std::fs::metadata(path).map_err(|_| SessionEnvironmentError::InvalidValue)?;
    let mode = metadata.mode() & 0o777;
    if !metadata.is_dir() || mode & 0o111 == 0 || mode & 0o022 != 0 || !(metadata.uid() == uid || metadata.uid() == 0) { return Err(SessionEnvironmentError::InvalidValue); }
    Ok(())
}
