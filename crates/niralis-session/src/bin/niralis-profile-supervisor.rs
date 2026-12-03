fn main() {
    if niralis_session::profile_supervisor_candidate::run_profile_supervisor_child().is_err() {
        std::process::exit(1);
    }
}
