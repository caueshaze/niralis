#[cfg(test)]
#[path = "recovery_admin_tests.rs"]
mod tests;

fn peer_credentials(connection: &OwnedFd) -> io::Result<libc::ucred> {
    let mut credentials: libc::ucred = unsafe { zeroed() };
    let mut length = size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            connection.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 || length as usize != size_of::<libc::ucred>() {
        return Err(io::Error::last_os_error());
    }
    Ok(credentials)
}

fn bind_admin_socket() -> Result<OwnedFd> {
    let directory = Path::new(ADMIN_DIR);
    if !directory.exists() {
        fs::create_dir(directory)?;
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    }
    validate_root_path(directory, true)?;
    let socket = Path::new(ADMIN_SOCKET);
    if socket.exists() {
        return Err(NiralisdError::InvalidSocketPath(socket.to_path_buf()));
    }
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(NiralisdError::Io(io::Error::last_os_error()));
    }
    // SAFETY: socket returned a new descriptor.
    let listener = unsafe { OwnedFd::from_raw_fd(raw) };
    let address = socket_address(socket)?;
    let result = unsafe {
        libc::bind(
            listener.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            size_of::<libc::sa_family_t>() as libc::socklen_t
                + socket.as_os_str().as_bytes().len() as libc::socklen_t
                + 1,
        )
    };
    if result != 0 {
        return Err(NiralisdError::Io(io::Error::last_os_error()));
    }
    fs::set_permissions(socket, fs::Permissions::from_mode(0o600))?;
    validate_root_path(socket, false)?;
    if unsafe { libc::listen(listener.as_raw_fd(), 16) } != 0 {
        return Err(NiralisdError::Io(io::Error::last_os_error()));
    }
    Ok(listener)
}

fn validate_root_path(path: &Path, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let expected = if directory { 0o700 } else { 0o600 };
    if metadata.uid() != 0
        || metadata.gid() != 0
        || metadata.mode() & 0o777 != expected
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.file_type().is_socket())
    {
        return Err(NiralisdError::InvalidSocketPath(path.to_path_buf()));
    }
    Ok(())
}

fn socket_address(path: &Path) -> Result<libc::sockaddr_un> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.len() >= 108 || bytes.contains(&0) {
        return Err(NiralisdError::InvalidSocketPath(PathBuf::from(path)));
    }
    let mut address: libc::sockaddr_un = unsafe { zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (index, byte) in bytes.iter().enumerate() {
        address.sun_path[index] = *byte as libc::c_char;
    }
    Ok(address)
}
