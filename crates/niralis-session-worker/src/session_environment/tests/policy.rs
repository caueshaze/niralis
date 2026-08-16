use super::super::{safe_locale_entries, SessionEnvironment};

fn required() -> Vec<(String, String)> {
    [
        ("HOME", "/tmp"),
        ("USER", "u"),
        ("LOGNAME", "u"),
        ("SHELL", "/bin/sh"),
        ("PATH", "/usr/bin"),
        ("XDG_RUNTIME_DIR", "/run/user/1"),
        ("XDG_SESSION_TYPE", "wayland"),
        ("XDG_SESSION_CLASS", "user"),
        ("XDG_SESSION_DESKTOP", "niri"),
        ("XDG_CURRENT_DESKTOP", "niri"),
        ("DESKTOP_SESSION", "niri"),
        ("XDG_SESSION_ID", "c1"),
        ("XDG_SEAT", "seat0"),
        ("XDG_VTNR", "1"),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .collect()
}

#[test]
fn dangerous_and_greeter_style_keys_are_rejected() {
    let mut entries = required();
    entries.push(("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned()));
    assert!(SessionEnvironment::new(entries).is_err());
}

#[test]
fn deserialization_cannot_bypass_the_private_constructor() {
    let forged = r#"{"entries":[["HOME","/tmp"],["USER","u"],["LOGNAME","u"],["SHELL","/bin/sh"],["PATH","/usr/bin"],["XDG_RUNTIME_DIR","/run/user/1"],["XDG_SESSION_TYPE","wayland"],["XDG_SESSION_CLASS","user"],["XDG_SESSION_DESKTOP","niri"],["XDG_CURRENT_DESKTOP","niri"],["DESKTOP_SESSION","niri"],["XDG_SESSION_ID","c1"],["XDG_SEAT","seat0"],["XDG_VTNR","1"],["LD_PRELOAD","/tmp/evil.so"]]}"#;
    assert!(serde_json::from_str::<SessionEnvironment>(forged).is_err());
}

#[test]
fn pam_locale_is_allowlisted_bounded_and_conflict_free() {
    assert_eq!(
        safe_locale_entries(&[
            ("LC_TIME".to_owned(), "C.UTF-8".to_owned()),
            ("LANG".to_owned(), "pt_BR.UTF-8".to_owned())
        ])
        .unwrap(),
        vec![
            ("LANG".to_owned(), "pt_BR.UTF-8".to_owned()),
            ("LC_TIME".to_owned(), "C.UTF-8".to_owned())
        ]
    );
    assert!(safe_locale_entries(&[("PATH".to_owned(), "/tmp".to_owned())]).is_err());
    assert!(safe_locale_entries(&[
        ("LANG".to_owned(), "C".to_owned()),
        ("LANG".to_owned(), "C.UTF-8".to_owned())
    ])
    .is_err());
}

#[test]
fn dangerous_dynamic_loader_vars_and_secrets_never_enter_session_environment() {
    for forbidden in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "PYTHONPATH",
        "NIRALIS_TRANSACTION_CAPABILITY",
        "PASSWORD",
    ] {
        let mut entries = required();
        entries.push((forbidden.to_owned(), "sentinel".to_owned()));
        assert!(SessionEnvironment::new(entries).is_err(), "{forbidden}");
    }
}

#[test]
fn forbidden_conflict_is_fail_closed() {
    assert!(safe_locale_entries(&[("PATH".to_owned(), "/attacker/bin".to_owned())]).is_err());
    assert!(SessionEnvironment::new(vec![
        ("HOME".to_owned(), "/tmp".to_owned()),
        ("HOME".to_owned(), "/other".to_owned())
    ])
    .is_err());
}
