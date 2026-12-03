use std::os::unix::process::CommandExt;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;

use tracing::info;

struct SpawnedFixtureSupervisorTransport {
    handle: FixtureSupervisorTransportHandle,
    child_read_fd: libc::c_int,
    child_write_fd: libc::c_int,
}

fn spawn_worker(
    worker_path: &Path,
    worker_environment: &[(String, String)],
    fixture_supervisor_transport: bool,
    capability_child: Option<&UnixDatagram>,
    probe_child: Option<&UnixDatagram>,
) -> Result<(Child, UnixStream, Option<FixtureSupervisorTransportHandle>), SessionError> {
    const CHILD_SUPERVISOR_FD: libc::c_int = 3;
    let (parent_channel, child_channel) =
        UnixStream::pair().map_err(|_| SessionError::WorkerSpawnFailed)?;
    let child_channel_fd = child_channel.as_raw_fd();
    // Duplicate the source above the reserved 3/6 targets before pre_exec.
    let capability_source = capability_child
        .map(|fd| {
            let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
            if raw < 0 {
                Err(SessionError::WorkerSpawnFailed)
            } else {
                Ok(unsafe { File::from_raw_fd(raw) })
            }
        })
        .transpose()?;
    let capability_raw = capability_source.as_ref().map(AsRawFd::as_raw_fd);
    // Socket only, never the executable. Duplicate above reserved FDs to
    // avoid collisions with supervisor 3, status 4 and handoff 5.
    let probe_source = probe_child
        .map(|fd| {
            let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 20) };
            if raw < 0 {
                Err(SessionError::WorkerSpawnFailed)
            } else {
                Ok(unsafe { File::from_raw_fd(raw) })
            }
        })
        .transpose()?;
    let probe_raw = probe_source.as_ref().map(AsRawFd::as_raw_fd);
    if capability_raw.is_some() && fixture_supervisor_transport {
        return Err(SessionError::WorkerSpawnFailed);
    }
    let fixture_transport = if fixture_supervisor_transport {
        Some(create_fixture_supervisor_transport()?)
    } else {
        None
    };
    let fixture_child_read_fd = fixture_transport
        .as_ref()
        .map(|transport| transport.child_read_fd);
    let fixture_child_write_fd = fixture_transport
        .as_ref()
        .map(|transport| transport.child_write_fd);
    let mut command = Command::new(worker_path);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .env_clear()
        .envs(worker_environment.iter().cloned())
        .env(
            crate::WORKER_SUPERVISOR_FD_ENV,
            CHILD_SUPERVISOR_FD.to_string(),
        )
        .current_dir("/");
    command.env_remove(crate::WORKER_CAPABILITY_FD_ENV);
    command.env_remove("NIRALIS_PROBE_DIRECT_SOCKET_FD");
    if probe_raw.is_some() {
        command.env("NIRALIS_PROBE_DIRECT_SOCKET_FD", "7");
    }
    if capability_raw.is_some() {
        command.env(crate::WORKER_CAPABILITY_FD_ENV, "6");
    }
    if fixture_transport.is_some() {
        command
            .env(crate::FIXTURE_SUPERVISOR_TRANSPORT_ENV, "pipe")
            .env(
                crate::FIXTURE_SUPERVISOR_READ_FD_ENV,
                fixture_child_read_fd.expect("fixture read fd").to_string(),
            )
            .env(
                crate::FIXTURE_SUPERVISOR_WRITE_FD_ENV,
                fixture_child_write_fd
                    .expect("fixture write fd")
                    .to_string(),
            );
    }
    unsafe {
        command.pre_exec(move || {
            if child_channel_fd != CHILD_SUPERVISOR_FD
                && libc::dup2(child_channel_fd, CHILD_SUPERVISOR_FD) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let flags = libc::fcntl(CHILD_SUPERVISOR_FD, libc::F_GETFD);
            if flags < 0
                || libc::fcntl(
                    CHILD_SUPERVISOR_FD,
                    libc::F_SETFD,
                    flags & !libc::FD_CLOEXEC,
                ) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if let Some(fd) = probe_raw {
                if libc::dup2(fd, 7) < 0 || libc::fcntl(7, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if let Some(fd) = capability_raw {
                if libc::dup2(fd, 6) < 0 || libc::fcntl(6, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if let (Some(read_fd), Some(write_fd)) = (fixture_child_read_fd, fixture_child_write_fd)
            {
                for fd in [read_fd, write_fd] {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
            }
            Ok(())
        });
    }
    let result = command.spawn();
    drop(child_channel);
    match result {
        Ok(child) => {
            info!(path = %worker_path.display(), "spawned session worker");
            Ok((
                child,
                parent_channel,
                fixture_transport.map(|transport| transport.handle),
            ))
        }
        Err(error) => {
            tracing::error!(
                path = %worker_path.display(),
                errno = ?error.raw_os_error(),
                kind = ?error.kind(),
                error = %error,
                "failed to spawn session worker"
            );
            Err(SessionError::WorkerSpawnFailed)
        }
    }
}

fn create_fixture_supervisor_transport() -> Result<SpawnedFixtureSupervisorTransport, SessionError>
{
    let mut launcher_to_fixture = [0; 2];
    let mut fixture_to_launcher = [0; 2];
    if unsafe { libc::pipe2(launcher_to_fixture.as_mut_ptr(), libc::O_CLOEXEC) } < 0
        || unsafe { libc::pipe2(fixture_to_launcher.as_mut_ptr(), libc::O_CLOEXEC) } < 0
    {
        return Err(SessionError::WorkerSpawnFailed);
    }
    Ok(SpawnedFixtureSupervisorTransport {
        handle: FixtureSupervisorTransportHandle {
            reader: unsafe { File::from_raw_fd(fixture_to_launcher[0]) },
            writer: unsafe { File::from_raw_fd(launcher_to_fixture[1]) },
        },
        child_read_fd: launcher_to_fixture[0],
        child_write_fd: fixture_to_launcher[1],
    })
}

fn spawn_writer(
    stdin: ChildStdin,
    request: WorkerRequest,
) -> (JoinHandle<()>, Receiver<Result<(), SessionError>>) {
    let (sender, receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut stdin = stdin;
        let _ = sender.send(write_envelope(&mut stdin, request));
    });
    (handle, receiver)
}
