fn main() {
    // Cargo sets PROFILE to debug for development/test and release for its
    // production release family, independently of debug-assertions settings.
    let fixtures = std::env::var_os("CARGO_FEATURE_TEST_FIXTURES").is_some();
    let profile = std::env::var("PROFILE").expect("Cargo supplies PROFILE");
    if fixtures && profile != "debug" {
        panic!("niralis-discovery test-fixtures are prohibited in production release profiles");
    }
}
