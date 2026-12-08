//! Unprivileged process harness. Synthetic SELinux status is explicitly not
//! evidence that the effective policy constrains either carrier.
use super::*;
use crate::i1c_policy_window::EffectivePolicyWindow;
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixStream};
use std::time::{Duration, Instant};

pub fn run_fixture() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("sanitize") => {
            let existed = unsafe { libc::fcntl(3, libc::F_GETFD) } >= 0;
            bootstrap::sanitize()?;
            if !existed
                || unsafe { libc::fcntl(3, libc::F_GETFD) } != -1
                || unsafe { libc::prctl(libc::PR_GET_DUMPABLE) } != 0
                || unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
            {
                return Err(io::Error::other("sanitation failed"));
            }
            Ok(())
        }
        Some("capture") => {
            bootstrap::sanitize()?;
            let bootstrap = bootstrap::Bootstrap {
                policy: EffectivePolicyWindow::fixture(),
            };
            runtime::run(bootstrap)
        }
        Some("owner") => {
            let path = args.get(2).ok_or_else(|| io::Error::other("path"))?.clone();
            // Descriptors are removed before the executable is opened here.
            bootstrap::sanitize()?;
            let file = std::fs::File::open(path)?;
            let executable =
                niralis_discovery::verified_executable::VerifiedExecutable::measure(file)?;
            let bootstrap = bootstrap::Bootstrap {
                policy: EffectivePolicyWindow::fixture(),
            };
            runtime::transport(
                bootstrap,
                [4; 32],
                executable,
                Instant::now() + Duration::from_secs(10),
            )
        }
        Some("queued") => {
            let address = SocketAddr::from_abstract_name(
                args.get(2)
                    .ok_or_else(|| io::Error::other("address"))?
                    .as_bytes(),
            )?;
            let socket = UnixStream::connect_addr(&address)?;
            // Leave SCM_RIGHTS in the kernel queue until this process dies.
            std::thread::sleep(Duration::from_secs(20));
            drop(socket);
            Ok(())
        }
        Some("probe" | "exec") => {
            let address = SocketAddr::from_abstract_name(
                args.get(2)
                    .ok_or_else(|| io::Error::other("address"))?
                    .as_bytes(),
            )?;
            let socket = UnixStream::connect_addr(&address)?;
            let fd = crate::capability_transport::receive(&socket, &[4; 32])?;
            let verified =
                niralis_discovery::verified_executable::VerifiedExecutable::measure(fd.into())?;
            let receipt = serde_json::json!({"version":7,"binding":vec![4u8;32],
                "verity_measure":verified.verity_digest().to_vec(),"probe_pid":std::process::id()});
            crate::confirmation_pipe::ConfirmationWriter::receive(&socket, &[4; 32])?
                .confirm(&serde_json::to_vec(&receipt)?)?;
            if args[1] == "exec" {
                use std::io::Read;
                use std::os::fd::AsRawFd;
                let mut command = [0u8; 1];
                std::io::stdin().read_exact(&mut command)?;
                if command != [1] {
                    return Err(io::Error::other("commit command"));
                }
                drop(socket);
                let file = verified.into_file();
                let argv = [c"owned-fixture".as_ptr(), std::ptr::null()];
                let envp: [*const libc::c_char; 1] = [std::ptr::null()];
                unsafe {
                    libc::syscall(
                        libc::SYS_execveat,
                        file.as_raw_fd(),
                        c"".as_ptr(),
                        argv.as_ptr(),
                        envp.as_ptr(),
                        libc::AT_EMPTY_PATH,
                    );
                }
                return Err(io::Error::last_os_error());
            }
            // Keep the received FD and endpoint until the producer kills this
            // exact pidfd. This tests kernel teardown, not a peer close claim.
            std::thread::sleep(Duration::from_secs(3));
            drop(verified);
            Ok(())
        }
        _ => Err(io::Error::other("fixture mode")),
    }
}
