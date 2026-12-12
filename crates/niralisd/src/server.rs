include!("server/socket_nss.rs");
include!("server/connection_generation.rs");
mod recovery_admin;
include!("server/client_protocol.rs");
include!("server/observation.rs");
include!("server/client_protocol_tests.rs");
include!("server/client_protocol_matrix_tests.rs");

include!("server/routing_tests.rs");

include!("server/worker_routing_tests.rs");

include!("server/cancel_delivery_regression.rs");

include!("server/pam_routing_matrix_tests.rs");

include!("server/transport_limits_tests.rs");

include!("server/observation_baseline_tests.rs");

#[cfg(all(test, feature = "supervisor-test-fixtures"))]
#[path = "server/observation_tests.rs"]
mod observation_tests;
