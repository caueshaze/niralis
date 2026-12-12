use std::path::PathBuf;

use clap::Parser;
use niralis_discovery::{
    NssUserDirectory, SessionDirectory, SessionDiscoveryConfig, SessionSourceTrustPolicy,
    UserDirectory, UserDiscoveryConfig,
};
use niralisd::config::{AuthBackend, Config, DEFAULT_CONFIG_PATH};
use niralisd::handler::DaemonHandler;
use niralisd::login_backend::build_login_backend;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(version, about = "Niralis display manager daemon")]
struct Cli {
    #[arg(long, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("niralisd: {error}");
        std::process::exit(1);
    }
}

type MainResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn run() -> MainResult<()> {
    let cli = Cli::parse();
    let config = Config::load_default_or_builtin(&cli.config)?;

    init_logging(&config.daemon.log_level)?;
    info!(config = %cli.config.display(), "starting niralisd");

    // Bootstrap before any catalog discovery, profile registration or server
    // request; failure leaves profile unavailable for this daemon lifetime.
    let mut profile_supervisor =
        niralisd::profile_supervisor::ProfileSupervisorCoordinator::bootstrap(
            config.profile_supervisor.as_ref(),
        );
    let login_backend = build_login_backend(&config)?;
    // Even absent or failed child bootstrap must never reopen the old profile
    // writer. If the old side cannot be sealed, discard the new owner.
    if config.profile_supervisor.is_some() && !login_backend.seal_legacy_profile_admission() {
        tracing::warn!(
            "legacy profile writer could not be sealed; child authority remains disabled"
        );
        profile_supervisor.shutdown();
        profile_supervisor = niralisd::profile_supervisor::ProfileSupervisorCoordinator::disabled();
    }
    let user_directory = build_user_directory(&config);
    let session_directory = build_session_directory(&config)?;
    let handler = DaemonHandler::new_with_profile_supervisor(
        config.clone(),
        login_backend,
        user_directory,
        session_directory,
        profile_supervisor,
    );
    niralisd::server::run(&config, handler)?;

    Ok(())
}

fn build_user_directory(config: &Config) -> Box<dyn UserDirectory> {
    Box::new(NssUserDirectory::new(UserDiscoveryConfig {
        min_uid: config.users.min_uid,
        allow_root: config.users.allow_root,
        exclude: config.users.exclude.clone(),
    }))
}

fn build_session_directory(config: &Config) -> MainResult<Box<dyn SessionDirectory>> {
    let directory = niralis_discovery::DesktopSessionDirectory::new(SessionDiscoveryConfig {
        wayland_dirs: config.sessions.wayland_dirs.clone(),
        include_x11: config.sessions.include_x11,
        x11_dirs: config.sessions.x11_dirs.clone(),
        exec_search_path: config.sessions.exec_search_path.clone(),
        source_trust: if matches!(config.auth.backend, AuthBackend::Pam) {
            SessionSourceTrustPolicy::RootOwned
        } else {
            SessionSourceTrustPolicy::Permissive
        },
    });
    let mut catalog = directory.load_catalog()?;
    if let Some(supervisor) = config.profile_supervisor.as_ref().filter(|s| s.enabled) {
        for profile in &supervisor.profiles {
            // profile.session is the stable configured desktop-entry name
            // (e.g. "niri"); the catalog's public ids are randomized
            // per-load SessionIds and must be resolved through it.
            let session_id = catalog
                .session_id_for_configured_name(&profile.session)
                .map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "configured profile session '{}' is ambiguous: {error}",
                            profile.session
                        ),
                    )
                })?
                .ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("configured profile session '{}' not found", profile.session),
                    )
                })?;
            catalog.register_trusted_profile(session_id, &profile.path)?;
        }
    }
    Ok(Box::new(catalog))
}

fn init_logging(log_level: &str) -> MainResult<()> {
    let filter = EnvFilter::try_from_default_env().or_else(|_| EnvFilter::try_new(log_level))?;

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init()?;

    Ok(())
}
