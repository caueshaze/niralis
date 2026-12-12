use super::*;

fn stalled() -> (WorkerSupervisor, mpsc::Receiver<WorkerSupervisorMessage>) {
    let (sender, receiver) = mpsc::channel();
    (WorkerSupervisor { sender, join: Mutex::new(None), retained_capability_cleanup: Mutex::new(Vec::new()), unresolved_cleanup: Mutex::new(Vec::new()), unsent_cleanup_authorities: Mutex::new(Vec::new()) }, receiver)
}
#[test]
fn d2_stalled_backend_observation_and_startup_query_are_unknown() {
    let (supervisor, receiver) = stalled();
    let snapshot = supervisor.observe_seat("seat0");
    assert_eq!(snapshot.availability(), niralis_protocol::SeatAvailability::UnknownBackendUnavailable);
    assert!(snapshot.identity().is_none());
    assert!(supervisor.startup_capture_state().is_err());
    drop(receiver);
    assert!(supervisor.observe_seat("seat0").identity().is_none());
    assert!(supervisor.startup_capture_state().is_err());
}
