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
            .0,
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
        unsafe { libc::geteuid() },
        100,
        false,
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
        unsafe { libc::geteuid() },
        100,
        false,
        || {
            std::fs::rename(&other, &path).unwrap();
        },
    );
    if let Ok((bytes, _)) = result {
        assert_eq!(bytes, b"original");
    }
}
