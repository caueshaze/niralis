use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn anchored_capture_bounds_and_refuses_symlinks_and_writable_ancestors() {
    let temp = tempfile::tempdir().unwrap();
    let root = || File::open(temp.path()).unwrap();
    let uid = unsafe { libc::geteuid() };
    std::fs::write(temp.path().join("good"), b"hello").unwrap();
    assert_eq!(
        capture_at(root(), Path::new("good"), uid, 5, false)
            .unwrap()
            .bytes,
        b"hello"
    );
    assert!(capture_at(root(), Path::new("good"), uid, 4, false).is_err());
    std::os::unix::fs::symlink("good", temp.path().join("link")).unwrap();
    assert!(capture_at(root(), Path::new("link"), uid, 5, false).is_err());
    std::fs::create_dir(temp.path().join("writable")).unwrap();
    std::fs::set_permissions(
        temp.path().join("writable"),
        std::fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    std::fs::write(temp.path().join("writable/file"), b"x").unwrap();
    assert!(capture_at(root(), Path::new("writable/file"), uid, 5, false).is_err());
}
#[test]
fn detects_in_place_mutation_during_capture() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("file");
    std::fs::write(&path, b"original").unwrap();
    let directory = File::open(temp.path()).unwrap();
    let result = capture_at_with(
        directory,
        Path::new("file"),
        Trust {
            uid: unsafe { libc::geteuid() },
            gid: 0,
            strict: false,
        },
        100,
        false,
        std::time::Instant::now() + super::super::profile_budget::TIME_LIMIT,
        || {
            std::fs::write(&path, b"replacement").unwrap();
        },
    );
    assert!(result.is_err());
}

#[test]
fn refuses_fifo_and_socket_before_read_open() {
    use std::os::unix::net::UnixListener;

    let temp = tempfile::tempdir().unwrap();
    let fifo = CString::new(temp.path().join("fifo").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let _socket = UnixListener::bind(temp.path().join("socket")).unwrap();
    for name in ["fifo", "socket"] {
        assert!(capture_at(
            File::open(temp.path()).unwrap(),
            Path::new(name),
            unsafe { libc::geteuid() },
            100,
            false,
        )
        .is_err());
    }
}

#[test]
fn rename_during_capture_never_reads_replacement() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("file");
    let other = temp.path().join("replacement");
    std::fs::write(&path, b"original").unwrap();
    std::fs::write(&other, b"substitute").unwrap();
    let directory = File::open(temp.path()).unwrap();
    let result = capture_at_with(
        directory,
        Path::new("file"),
        Trust {
            uid: unsafe { libc::geteuid() },
            gid: 0,
            strict: false,
        },
        100,
        false,
        std::time::Instant::now() + super::super::profile_budget::TIME_LIMIT,
        || {
            std::fs::rename(&other, &path).unwrap();
        },
    );
    if let Ok(captured) = result {
        assert_eq!(captured.bytes, b"original");
    }
}

#[test]
fn strict_capture_rejects_wrong_authority_hardlinks_and_writer_breaks() {
    use std::os::unix::fs::OpenOptionsExt;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profile");
    std::fs::write(&path, b"content").unwrap();
    let trust = Trust {
        uid: unsafe { libc::geteuid() },
        gid: unsafe { libc::getegid() },
        strict: true,
    };
    let read = |policy, hook: &mut dyn FnMut()| {
        capture_at_with(
            File::open(temp.path()).unwrap(),
            Path::new("profile"),
            policy,
            100,
            false,
            std::time::Instant::now() + super::super::profile_budget::TIME_LIMIT,
            hook,
        )
    };
    let captured = read(trust, &mut || {}).unwrap();
    assert_eq!(captured.bytes, b"content");
    assert!(captured.mount_id.is_some());
    drop(captured);
    assert!(read(
        Trust {
            uid: trust.uid.wrapping_add(1),
            ..trust
        },
        &mut || {}
    )
    .is_err());
    assert!(read(
        Trust {
            gid: trust.gid.wrapping_add(1),
            ..trust
        },
        &mut || {}
    )
    .is_err());
    std::fs::hard_link(&path, temp.path().join("second-name")).unwrap();
    assert!(read(trust, &mut || {}).is_err());
    std::fs::remove_file(temp.path().join("second-name")).unwrap();
    let writer = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    assert!(read(trust, &mut || {}).is_err());
    drop(writer);
    assert!(read(trust, &mut || {
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .is_err());
    })
    .is_err());
}

#[test]
fn rejects_nested_symlinks_growth_and_expired_deadline() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("real")).unwrap();
    let path = temp.path().join("real/file");
    std::fs::write(&path, b"abc").unwrap();
    std::os::unix::fs::symlink("real", temp.path().join("alias")).unwrap();
    let uid = unsafe { libc::geteuid() };
    assert!(capture_at(
        File::open(temp.path()).unwrap(),
        Path::new("alias/file"),
        uid,
        8,
        false
    )
    .is_err());
    let trust = Trust {
        uid,
        gid: 0,
        strict: false,
    };
    assert!(capture_at_with(
        File::open(temp.path()).unwrap(),
        Path::new("real/file"),
        trust,
        8,
        false,
        std::time::Instant::now(),
        || {}
    )
    .is_err());
    assert!(capture_at_with(
        File::open(temp.path()).unwrap(),
        Path::new("real/file"),
        trust,
        8,
        false,
        std::time::Instant::now() + std::time::Duration::from_secs(5),
        || std::fs::write(&path, b"abcdefghij").unwrap()
    )
    .is_err());
}
