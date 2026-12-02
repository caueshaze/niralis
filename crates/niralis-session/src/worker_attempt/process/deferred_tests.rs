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
                session: SessionInfo {
                    id: "niri".into(),
                    name: "Niri".into(),
                    kind: SessionKind::Wayland,
                },
            },
        };
        let environment = vec![
            ("TEST_READY".into(), ready.to_string_lossy().into_owned()),
            ("TEST_SEEN".into(), seen.to_string_lossy().into_owned()),
        ];
        let mut attempt = WorkerAttempt::spawn(&worker, &environment, request, false).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while !ready.exists() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(!seen.exists());
        attempt.wait_writer(deadline).unwrap();
        let status = attempt.wait_child(deadline).unwrap().unwrap();
        assert!(status.success());
        assert!(seen.exists());
    }
    #[test]
    fn spawn_worker_inherits_capability_channel_only_when_requested() {
        use std::os::unix::net::UnixDatagram;
        let root = tempfile::tempdir().unwrap();
        let worker = root.path().join("worker.sh");
        std::fs::write(&worker, r#"#!/bin/sh
if [ "${NIRALIS_WORKER_CAPABILITY_FD:-absent}" = 6 ]; then test -S /proc/self/fd/6; else test "${NIRALIS_WORKER_CAPABILITY_FD:-absent}" = absent; fi
"#).unwrap();
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (parent, child_socket) = UnixDatagram::pair().unwrap();
        let (mut child, supervisor, _) =
            spawn_worker(&worker, &[], false, Some(&child_socket)).unwrap();
        assert!(child.wait().unwrap().success());
        drop(supervisor);
        drop(parent);
        drop(child_socket);
        let env = vec![(crate::WORKER_CAPABILITY_FD_ENV.to_string(), "6".to_string())];
        let (mut traditional, supervisor, _) = spawn_worker(&worker, &env, false, None).unwrap();
        assert!(traditional.wait().unwrap().success());
        drop(supervisor);
    }
}
