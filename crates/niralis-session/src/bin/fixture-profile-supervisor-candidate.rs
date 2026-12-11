fn main() {
    let result = if std::env::args().nth(1).as_deref() == Some("--rights-test") {
        niralis_session::profile_supervisor_candidate::fixture_rejects_rights_without_leak()
    } else if std::env::args().nth(1).as_deref() == Some("--quiescence-test") {
        niralis_session::profile_supervisor_candidate::fixture_quiescence_rejects_open_regular_file(
        )
    } else if std::env::args().nth(1).as_deref() == Some("--thread-test") {
        niralis_session::profile_supervisor_candidate::fixture_quiescence_rejects_other_threads()
    } else if std::env::args().nth(1).as_deref() == Some("--rights-second-test") {
        niralis_session::profile_supervisor_candidate::fixture_rejects_second_attempt_rights_without_leak()
    } else if matches!(
        std::env::args().nth(1).as_deref(),
        Some(
            "--fault-rights-second"
                | "--fault-replay-challenge-second"
                | "--fault-terminal-replay-second"
        )
    ) {
        let mode = std::env::args()
            .nth(1)
            .unwrap()
            .trim_start_matches("--fault-")
            .trim_end_matches("-second")
            .to_owned();
        niralis_session::profile_supervisor_candidate::fixture_run_second_attempt_fault(&mode)
    } else {
        niralis_session::profile_supervisor_candidate::run_fixture_child()
    };
    if result.is_err() {
        std::process::exit(1);
    }
}
