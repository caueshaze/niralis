{
    let desktop_source = PathBuf::from(std::ffi::OsString::from_vec(
        launch_plan.source_path.clone(),
    ));
    match crate::session_environment::desktop_session_from_source(&desktop_source) {
        Ok(value) => value,
        Err(error) => {
            warn!(?error, "worker rejected invalid catalog desktop identifier before PAM open");
            drop(transaction);
            write_envelope(
                writer,
                WorkerResponse::SessionFailed {
                    code: WorkerSessionFailureCode::RuntimeEnvironmentFailed,
                },
            )?;
            return Err(SessionError::AuthenticatedSessionFailed);
        }
    }
}
