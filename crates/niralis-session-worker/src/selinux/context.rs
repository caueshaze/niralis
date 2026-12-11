use std::ffi::CStr;

use super::{Library, SelinuxError};

pub(super) unsafe fn enabled(library: &Library) -> Result<bool, SelinuxError> {
    let function = library
        .get::<unsafe extern "C" fn() -> libc::c_int>(b"is_selinux_enabled\0")
        .map_err(|_| SelinuxError::Unavailable)?;
    match function() {
        value if value > 0 => Ok(true),
        0 => Ok(false),
        _ => Err(SelinuxError::QueryFailed),
    }
}

pub(super) unsafe fn read_context(
    query: unsafe extern "C" fn(*mut *mut libc::c_char) -> libc::c_int,
) -> Result<Option<String>, SelinuxError> {
    let mut value = std::ptr::null_mut();
    if query(&mut value) < 0 {
        return Err(SelinuxError::QueryFailed);
    }
    if value.is_null() {
        return Ok(None);
    }
    let context = CStr::from_ptr(value)
        .to_str()
        .map_err(|_| SelinuxError::InvalidContext)?
        .to_owned();
    libc::free(value.cast());
    Ok(Some(context))
}

pub(super) unsafe fn read_context_with_pid(
    query: unsafe extern "C" fn(libc::pid_t, *mut *mut libc::c_char) -> libc::c_int,
    pid: u32,
) -> Result<Option<String>, SelinuxError> {
    let mut value = std::ptr::null_mut();
    if query(pid as libc::pid_t, &mut value) < 0 {
        return Err(SelinuxError::QueryFailed);
    }
    if value.is_null() {
        return Ok(None);
    }
    let context = CStr::from_ptr(value)
        .to_str()
        .map_err(|_| SelinuxError::InvalidContext)?
        .to_owned();
    libc::free(value.cast());
    Ok(Some(context))
}

#[cfg(test)]
mod tests {
    use super::super::{PamSelinuxExecContext, SelinuxError};

    #[test]
    fn profile_context_preserves_user_role_range_and_rejects_wrong_source() {
        assert_eq!(super::super::profile_probe_context("system_u:system_r:niralis_t:s0:c1,c2").unwrap(), "system_u:system_r:niralis_i1c_probe_t:s0:c1,c2");
        for bad in ["a:b:unconfined_t:s0", "a::niralis_t:s0", "a:b:niralis_t", "a:b:niralis_t:s0\n"] {
            assert!(super::super::profile_probe_context(bad).is_err());
        }
    }

    #[test]
    fn prepared_selinux_resolves_symbol_without_applying_context() {
        assert!(super::super::PreparedSelinuxExec::prepare().is_ok());
    }

    #[test]
    fn prepared_selinux_rejects_library_without_required_symbol() {
        let libc = unsafe { libloading::Library::new("libc.so.6") }.unwrap();
        assert!(matches!(super::super::PreparedSelinuxExec::from_library(libc), Err(SelinuxError::Unavailable)));
    }

    #[test]
    fn accepts_a_basic_pam_selinux_context() {
        assert!(
            PamSelinuxExecContext::new("unconfined_u:unconfined_r:unconfined_t:s0".to_owned())
                .is_ok()
        );
    }

    #[test]
    fn accepts_a_pam_selinux_context_with_an_mls_range() {
        assert!(PamSelinuxExecContext::new(
            "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023".to_owned()
        )
        .is_ok());
    }

    #[test]
    fn rejects_missing_fields_nul_and_oversized_contexts() {
        for value in [
            "unconfined_u:unconfined_r:unconfined_t".to_owned(),
            "unconfined_u:unconfined_r:unconfined_t:s0\0bad".to_owned(),
            "a".repeat(4097),
        ] {
            assert_eq!(
                PamSelinuxExecContext::new(value),
                Err(SelinuxError::InvalidContext)
            );
        }
    }
}
