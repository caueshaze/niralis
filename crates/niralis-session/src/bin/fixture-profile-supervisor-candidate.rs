fn main() {
    if niralis_session::profile_supervisor_candidate::run_fixture_child().is_err() { std::process::exit(1); }
}
