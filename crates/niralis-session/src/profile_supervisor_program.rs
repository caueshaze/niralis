pub(crate) fn require_root_owned_program(path:&Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() || path.components().any(|c| !matches!(c,std::path::Component::RootDir|std::path::Component::Normal(_))) {
        return Err(denied());
    }
    let mut part = Some(path);
    let mut executable = true;
    while let Some(node) = part {
        let m = std::fs::symlink_metadata(node)?;
        if m.file_type().is_symlink() || m.uid() != 0 || m.mode() & 0o022 != 0
            || (executable && (!m.is_file() || m.mode() & 0o111 == 0))
            || (!executable && !m.is_dir()) { return Err(denied()); }
        executable = false;
        part = node.parent();
    }
    Ok(())
}
