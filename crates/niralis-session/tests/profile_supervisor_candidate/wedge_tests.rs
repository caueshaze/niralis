// NIR-I1C-SUPERVISOR-WEDGE (D1) process regressions: explicit bounded
// teardown reaps the supervisor child on every closing path, including a
// never-bound child still awaiting its first hello frame (where closing
// the socket alone never wakes it).
fn wait_pid_gone(pid: u32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while (unsafe { libc::kill(pid as i32, 0) }) == 0 && std::time::Instant::now() < deadline {
        std::thread::yield_now();
    }
    assert_eq!(
        unsafe { libc::kill(pid as i32, 0) },
        -1,
        "child {pid} must be reaped, not orphaned"
    );
}

#[test]
fn never_bound_disconnect_and_wait_reaps_before_first_frame() {
    let unbound = prestart_fixture(fixture_exe()).unwrap();
    let pid = unbound.pid().unwrap();
    assert_eq!(unsafe { libc::kill(pid as i32, 0) }, 0);
    let start = std::time::Instant::now();
    unbound.disconnect_and_wait().unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "teardown must be bounded"
    );
    wait_pid_gone(pid);
}

#[test]
fn idle_transport_disconnect_and_wait_reaps_after_clean_rollback() {
    let mut first = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(944))
        .unwrap();
    first.request_authority().unwrap();
    first.complete_authority(Outcome::Reserved).unwrap();
    first.request_rollback(proof(944), None).unwrap();
    first.complete_rollback(true).unwrap();
    let transport = first.into_transport().unwrap();
    let pid = transport.pid();
    transport.disconnect_and_wait().unwrap();
    wait_pid_gone(pid);
}

// Review B3: the two tests below reach the effective teardown-timeout
// branch (reap_bounded -> false, disconnect_and_wait -> Err) through the
// injectable zero bound. They are distinct from the success-branch tests
// above (child already dead, or SIGKILL reap observed inside the bound):
// here the exit is NOT confirmed within the bound, yet the parent socket
// must already be closed and the child must still be collected afterwards
// by the deferred reaper (pid eventually gone, not a lingering zombie).
fn assert_fd_closed(fd: i32) {
    assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EBADF),
        "parent socket fd {fd} must be closed even when teardown times out"
    );
}

#[test]
fn transport_teardown_timeout_closes_socket_and_defers_reap() {
    let mut first = prestart_fixture(fixture_exe())
        .unwrap()
        .bind(binding(947))
        .unwrap();
    first.request_authority().unwrap();
    first.complete_authority(Outcome::Reserved).unwrap();
    first.request_rollback(proof(947), None).unwrap();
    first.complete_rollback(true).unwrap();
    let transport = first.into_transport().unwrap();
    let pid = transport.pid();
    let fd = transport.socket_fd_for_test();
    let start = std::time::Instant::now();
    assert!(
        transport
            .disconnect_and_wait_with_timeout(std::time::Duration::ZERO)
            .is_err(),
        "zero bound must reach the timeout branch with a live child"
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    assert_fd_closed(fd);
    wait_pid_gone(pid);
}

#[test]
fn never_bound_teardown_timeout_closes_socket_and_defers_reap() {
    let unbound = prestart_fixture(fixture_exe()).unwrap();
    let pid = unbound.pid().unwrap();
    let fd = unbound.socket_fd_for_test().unwrap();
    let start = std::time::Instant::now();
    assert!(
        unbound
            .disconnect_and_wait_with_timeout(std::time::Duration::ZERO)
            .is_err(),
        "zero bound must reach the timeout branch with a live child"
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    assert_fd_closed(fd);
    wait_pid_gone(pid);
}

#[test]
fn failed_second_bind_attempt_reaps_fault_child() {
    let transport = fault_transport("--fault-replay-challenge-second", 945);
    let pid = transport.pid();
    assert!(transport.bind_attempt(binding(946)).is_err());
    wait_pid_gone(pid);
}
