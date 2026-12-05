fn main() {
    if niralis_session::i1c_owner::run_fixture().is_err() {
        std::process::exit(1);
    }
}
