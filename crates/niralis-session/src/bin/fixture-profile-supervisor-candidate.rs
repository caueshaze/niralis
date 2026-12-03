fn main() {
    let result = if std::env::args().nth(1).as_deref() == Some("--rights-test") {
        niralis_session::profile_supervisor_candidate::fixture_rejects_rights_without_leak()
    } else {
        niralis_session::profile_supervisor_candidate::run_fixture_child()
    };
    if result.is_err() { std::process::exit(1); }
}
