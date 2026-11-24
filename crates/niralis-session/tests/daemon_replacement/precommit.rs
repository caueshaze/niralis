#[test]
fn precommit_worker_is_reconciled_after_daemon_replacement() {
    let mut daemon_a = DaemonFixture::spawn_with_env("restart-reconciles", &[("NIRALIS_FIXTURE_PRECOMMIT_BARRIER", "1")]);
    assert!(daemon_a.receive_barrier().starts_with("ready "));
    daemon_a.start();
    let (stream, _) = daemon_a.report.accept().expect("precommit worker report");
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line).unwrap();
    let worker: u32 = line.trim().parse().unwrap();
    let worker_pidfd = pidfd_open(worker);
    daemon_a.worker_report = Some(stream);
    let admission = daemon_a.recovery.parent().unwrap().join("admission");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let record = fs::read_dir(&admission).unwrap().flatten().find_map(|entry| {
            let bytes = fs::read(entry.path()).ok()?;
            serde_json::from_slice::<serde_json::Value>(&bytes).ok()
        });
        if let Some(record) = record {
            if record["worker_pid"].as_u64() == Some(u64::from(worker)) && record["worker_starttime"].as_u64().is_some() {
                break;
            }
        }
        assert!(std::time::Instant::now() < deadline, "precommit identity not recorded");
        std::thread::yield_now();
    }
    daemon_a.kill_exact();
    assert!(proc_exists(worker));
    let mut daemon_b = DaemonFixture::spawn_reusing_storage("restart-reconciles", &daemon_a.recovery);
    assert!(daemon_b.receive_barrier().starts_with("ready "));
    wait_pidfd(&worker_pidfd);
    assert!(fs::read_dir(&admission).unwrap().next().is_none());
    daemon_b.start();
    let processes = daemon_b.receive_processes();
    assert!(daemon_b.receive_barrier().starts_with("started "));
    let worker_b = pidfd_open(processes[0]);
    let leader_b = pidfd_open(processes[1]);
    let member_b = pidfd_open(processes[2]);
    daemon_b.kill_exact();
    kill_pidfd(&worker_b);
    kill_pidfd(&leader_b);
    kill_pidfd(&member_b);
}
