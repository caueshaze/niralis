use niralis_session::{
    WorkerEnvelope, WorkerResponse, WorkerSessionFailureCode, WORKER_PROTOCOL_VERSION,
};

fn main() {
    // Optional test barrier: keep this short-lived worker alive until its
    // precommit identity has been persisted by the supervisor fixture.
    if let Some(path) = std::env::var_os("NIRALIS_TEST_WORKER_RELEASE") {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !std::path::Path::new(&path).exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "worker identity barrier timed out"
            );
            std::thread::yield_now();
        }
    }
    let payload = serde_json::to_string(&WorkerEnvelope {
        version: WORKER_PROTOCOL_VERSION,
        message: WorkerResponse::SessionFailed {
            code: WorkerSessionFailureCode::OpenFailed,
        },
    })
    .expect("response should serialize");
    println!("{payload}");
    std::process::exit(1);
}
