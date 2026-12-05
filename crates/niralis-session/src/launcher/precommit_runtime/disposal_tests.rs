use super::*;

#[path = "disposal_failpoint_tests.rs"]
mod disposal_failpoint_tests;
#[path = "disposal_persistence_tests.rs"]
mod disposal_persistence_tests;
#[path = "seat_registry_disposal_tests.rs"]
mod seat_registry_disposal_tests;

#[cfg(feature = "supervisor-test-fixtures")]
#[path = "owned_pipeline_tests.rs"]
mod owned_pipeline_tests;
