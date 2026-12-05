/// Recapture the selected executable and retain a verity-protected descriptor.
/// This does not authorize launch; callers must bind it to the active transaction.
pub(super) fn capture_verified_executable(
    profile: &TrustedSessionProfile,
    #[cfg(any(test, feature = "test-fixtures"))] fixture_capture: Option<FixtureCapture>,
) -> Result<
    crate::verified_executable::VerifiedExecutable,
    crate::verified_executable::VerifiedCaptureError,
> {
    let selected = profile.clone();
    let deadline = std::time::Instant::now() + super::profile_budget::TIME_LIMIT;
    super::profile_budget::run_confirmed(deadline, move || {
        #[cfg(any(test, feature = "test-fixtures"))]
        let capture = match fixture_capture {
            None => super::profile_file::capture(
                &selected.executable,
                256 * 1024 * 1024,
                true,
                deadline,
            )?,
            Some(FixtureCapture::Strict(root)) => super::profile_file::capture_strict_fixture(
                &root,
                &selected.executable,
                256 * 1024 * 1024,
                true,
                deadline,
            )?,
            Some(FixtureCapture::Permissive(_)) => {
                return Err(DiscoveryError::SessionSelectionChanged);
            }
        };
        #[cfg(not(any(test, feature = "test-fixtures")))]
        let capture =
            super::profile_file::capture(&selected.executable, 256 * 1024 * 1024, true, deadline)?;
        let current = CaptureIdentity::new(&capture.metadata, capture.mount_id);
        if current != selected.executable_captured_identity
            || digest(&capture.bytes, DigestDomain::Executable) != selected.executable_digest
            || !capture.intact_at(&selected.executable)
        {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        let file = capture
            .lease
            .as_ref()
            .ok_or(DiscoveryError::SessionSelectionChanged)?
            .file()
            .try_clone()
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        let verified = crate::verified_executable::VerifiedExecutable::measure(file)
            .map_err(|_| DiscoveryError::SessionSelectionChanged)?;
        if !capture.intact_at(&selected.executable) || std::time::Instant::now() >= deadline {
            return Err(DiscoveryError::SessionSelectionChanged);
        }
        Ok(verified)
    })
    .map_err(|error| match error {
        super::profile_budget::CaptureRunError::Rejected(_reason) => {
            crate::verified_executable::VerifiedCaptureError::Rejected
        }
        super::profile_budget::CaptureRunError::Indeterminate => {
            crate::verified_executable::VerifiedCaptureError::Indeterminate
        }
    })
}
