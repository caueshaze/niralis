mod login;
mod login_backend_errors;
mod requests;
mod support;

mod catalog_integration;
mod profile_backend_barriers;
mod profile_barriers;
mod profile_binding;
mod profile_dispatch;
mod profile_instance_hygiene;
mod profile_support;
mod profile_transfer_barriers;

mod daemon_cancellation;

mod traditional_cancel_barriers;

#[cfg(feature = "supervisor-test-fixtures")]
mod profile_handoff_transfer;
mod profile_pre_capture_guard;
#[cfg(feature = "supervisor-test-fixtures")]
mod profile_supervisor_coordinator_tests;
#[cfg(feature = "supervisor-test-fixtures")]
mod profile_supervisor_coordinator_wedge_tests;
