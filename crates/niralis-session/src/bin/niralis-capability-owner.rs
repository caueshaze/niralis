fn main() {
    // Never takes a capability from a parent. All bootstrap input is bytes.
    // No diagnostic fallback after sanitation may create a new IPC channel.
    let parent = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if niralis_session::i1c_owner::run(parent).is_err() {
        std::process::exit(1);
    }
}
