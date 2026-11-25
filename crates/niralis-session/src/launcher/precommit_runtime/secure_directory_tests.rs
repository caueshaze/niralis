use std::os::unix::fs::{symlink, PermissionsExt};
use tempfile::tempdir;

#[test]
fn search_only_ancestors_still_reject_symlinks_non_directories_and_weak_leaf_modes() {
    let root = tempdir().unwrap();
    let parent = root.path().join("search-only");
    std::fs::create_dir(&parent).unwrap();
    let real = parent.join("real");
    let weak = parent.join("weak");
    let regular = parent.join("regular");
    let link = parent.join("link");
    let dangling = parent.join("dangling");
    std::fs::create_dir(&real).unwrap();
    std::fs::create_dir(&weak).unwrap();
    std::fs::set_permissions(&weak, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::write(&regular, b"not a directory").unwrap();
    symlink(&real, &link).unwrap();
    symlink(parent.join("missing"), &dangling).unwrap();
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o100)).unwrap();

    let real_result = super::super::filesystem::open_secure_directory(&real);
    let created = real.join("created-intermediate").join("created-final");
    let created_result = super::super::filesystem::open_secure_directory(&created);
    let link_result = super::super::filesystem::open_secure_directory(&link);
    let dangling_result = super::super::filesystem::open_secure_directory(&dangling);
    let regular_result = super::super::filesystem::open_secure_directory(&regular.join("child"));
    let weak_result = super::super::filesystem::open_secure_directory(&weak);

    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(real_result.is_ok());
    assert!(created_result.is_ok());
    assert!(created.is_dir());
    assert!(link_result.is_err());
    assert!(dangling_result.is_err());
    assert!(regular_result.is_err());
    assert!(weak_result.is_err());
}
