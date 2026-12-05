fn terminal_proof_for_args(args: &[String]) -> (bool, Option<SessionChildTerminalProof>) {
    let terminal_args = if args.len() == 11
        && args[3] == "--terminal-seat"
        && args[5] == "--terminal-vtnr"
        && args[7] == "--terminal-major"
        && args[9] == "--terminal-minor"
    {
        Some((
            args[4].clone(),
            args[6].parse::<u32>().ok(),
            args[8].parse::<u32>().ok(),
            args[10].parse::<u32>().ok(),
        ))
    } else {
        None
    };
    let terminal_requested = terminal_args.is_some();
    let terminal_proof = terminal_args.and_then(|(seat, vtnr, major, minor)| {
        let (Some(vtnr), Some(major), Some(minor)) = (vtnr, major, minor) else {
            return None;
        };
        // FD 3 is the only deliberate terminal capability inherited from the
        // child. Do not reopen /dev/tty here: a new descriptor would not prove
        // the exact capability that crossed the privileged boundary.
        let fd_number = 3;
        let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
        if unsafe { libc::fstat(fd_number, &mut stat) } < 0
            || libc::major(stat.st_rdev) as u32 != major
            || libc::minor(stat.st_rdev) as u32 != minor
        {
            return None;
        }
        let sid = unsafe { libc::tcgetsid(fd_number) };
        let pgid = unsafe { libc::tcgetpgrp(fd_number) };
        let pid = std::process::id();
        if sid <= 0 || pgid <= 0 || sid as u32 != pid || pgid as u32 != pid {
            return None;
        }
        Some(SessionChildTerminalProof {
            seat,
            vtnr,
            fd: 3,
            device_major: major,
            device_minor: minor,
            controlling_sid: sid as u32,
            foreground_pgid: pgid as u32,
        })
    });
    (terminal_requested, terminal_proof)
}

fn validated_locale() -> (Vec<(String, String)>, Vec<String>) {
    let forbidden_names = [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_DEBUG",
        "GCONV_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "PERL5LIB",
        "PERLLIB",
        "RUBYLIB",
        "RUBYOPT",
        "NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
        "GIO_EXTRA_MODULES",
        "GIO_MODULE_DIR",
        "GTK_PATH",
        "GTK_IM_MODULE_FILE",
        "QT_PLUGIN_PATH",
        "QT_QPA_PLATFORM_PLUGIN_PATH",
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XAUTHORITY",
    ];
    let forbidden_variables_present: Vec<String> = forbidden_names
        .iter()
        .filter(|name| std::env::var_os(name).is_some())
        .map(|name| (*name).to_owned())
        .collect();
    if !forbidden_variables_present.is_empty() {
        std::process::exit(1);
    }
    let imported_locale = std::env::vars_os()
        .filter_map(|(key, value)| {
            let key = key.to_str()?.to_owned();
            if key == "LANG" || key == "LANGUAGE" || key.starts_with("LC_") {
                Some((key, value.to_str()?.to_owned()))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    (imported_locale, forbidden_variables_present)
}
