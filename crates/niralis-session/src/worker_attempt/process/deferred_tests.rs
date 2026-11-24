#[cfg(test)]
mod deferred_request_tests {
    use super::*;
    use niralis_protocol::{SessionInfo, SessionKind};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn request_is_not_sent_until_supervisor_releases_writer() {
        let root = tempfile::tempdir().unwrap();
        let worker = root.path().join("worker.sh");
        let ready = root.path().join("ready");
        let seen = root.path().join("seen");
        std::fs::write(&worker, "#!/bin/sh\nprintf ready > \"$TEST_READY\"\nIFS= read -r line || exit 1\nprintf seen > \"$TEST_SEEN\"\n").unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let request = WorkerRequest::PrepareSession {
            request: crate::SessionRequest {
                username: "fixture".into(),
                session: SessionInfo { id: "niri".into(), name: "Niri".into(), kind: SessionKind::Wayland },
            },
        };
        let environment = vec![("TEST_READY".into(), ready.to_string_lossy().into_owned()), ("TEST_SEEN".into(), seen.to_string_lossy().into_owned())];
        let mut attempt = WorkerAttempt::spawn(&worker, &environment, request, false).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !ready.exists() { assert!(Instant::now() < deadline); std::thread::yield_now(); }
        assert!(!seen.exists());
        attempt.wait_writer(deadline).unwrap();
        let status = attempt.wait_child(deadline).unwrap().unwrap();
        assert!(status.success());
        assert!(seen.exists());
    }
}
