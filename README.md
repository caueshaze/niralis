# Niralis

Niralis is a Wayland-first display manager written in Rust, with real PAM
authentication and worker-launched graphical sessions (logind/VT). Sessions
run traditionally by default; an opt-in TrustedProfile path (capability
owner + profile supervisor, verified executable handoff) stays disabled
unless the operator enables it explicitly. See "TrustedProfile staging"
below and `selinux/i1c-offline/README.md`.

## Crates

- `niralisd`: main daemon, config loading, Unix socket IPC, auth flow, rate limit.
- `niralis-protocol`: shared serde IPC types.
- `niralis-auth`: PAM (default) and mock authentication behind an `Authenticator` trait.
- `niralis-discovery`: session catalog discovery and verified executable capture.
- `niralis-session`: session launching, admission/SeatRegistry, TrustedProfile supervisor/owner clients.
- `niralis-session-worker`: privileged per-session worker (VT, PAM session, compositor exec).
- `niralisctl`: CLI for status, users, login, and root-only recovery inspection.

## Build Requirements

The Rust toolchain is pinned by `rust-toolchain.toml` (channel `1.96.0` with
`rustfmt` and `clippy`). With rustup present, `rustc --version` inside this
repository must report `rustc 1.96.0`; the first invocation installs that
exact toolchain. `Cargo.lock` (version 4) is tracked and must not be
regenerated casually. No MSRV below the pinned channel is claimed.

The PAM backend uses the Rust `pam` crate, which builds `pam-sys` with
`bindgen`. Development machines need PAM headers plus Clang/LLVM development
files available to the build (on openSUSE: `pam-devel`, `clang-devel`,
`llvm-devel`). A correctly prepared system should provide both:

```sh
which llvm-config
find /usr/lib64 -name 'libclang.so'
```

On openSUSE, install the development packages that provide those files, for
example `clang-devel` and `llvm-devel`. Other distributions use equivalent
packages such as `libclang-dev`/`clang` on Debian or Ubuntu, `clang-devel` and
`llvm-devel` on Fedora, or `clang` on Arch.

## Auth Backends

Production config defaults to PAM:

```toml
[auth]
backend = "pam"
pam_service = "niralis"
max_attempts = 5
cooldown_seconds = 10
```

For local smoke tests without PAM, use the mock backend:

```toml
[auth]
backend = "mock"
pam_service = "niralis"
max_attempts = 5
cooldown_seconds = 10
```

## Local Mock Smoke Test (development only)

Use a repo-local temporary config so the daemon does not need write access
to `/run`. Nothing essential may live in `/tmp`: use `target/manual-smoke/`:

```toml
[daemon]
socket = "target/manual-smoke/niralisd.sock"
log_level = "info"

[greeter]
command = "/usr/bin/niralis-greeter"
user = "niralis"

[auth]
backend = "mock"
pam_service = "niralis"
max_attempts = 5
cooldown_seconds = 10

[session]
default = "niri"
command = "niri-session"
```

Then run:

```sh
mkdir -p target/manual-smoke
cargo run -p niralisd -- --config target/manual-smoke/niralis.toml
cargo run -p niralisctl -- --socket target/manual-smoke/niralisd.sock status
cargo run -p niralisctl -- --socket target/manual-smoke/niralisd.sock users
printf '%s\n' test | cargo run -p niralisctl -- --socket target/manual-smoke/niralisd.sock login --user test --password-stdin --session niri
```

## Rebuild, install, and installed smoke

For local development, use the repository-owned installer rather than copying
individual binaries by hand. It uses one canonical layout:

```text
/usr/sbin/niralisd
/usr/bin/niralisctl
/usr/libexec/niralis-session-worker
/usr/libexec/niralis-session-child
/usr/libexec/niralis-session-probe
```

The systemd unit starts the daemon through the trusted `/usr/bin/setpriv`
binary with `--inh-caps=-all`. This empties only the inheritable capability
set before the daemon starts; it is required because the privileged session
child rejects inherited capabilities rather than carrying them across its
credential-drop boundary.

Installing the base SELinux policy is opt-in (`--selinux`); by default the
installer does not modify SELinux at all. Neither mode overwrites
`/etc/niralis/niralis.toml`:

```sh
./scripts/install-local.sh --install-selinux-policy
```

For the root-only VT quarantine inspection and explicit recovery procedure,
see [Recovery administration](docs/recovery-administration.md). It is not a
normal login-control interface and is unavailable through the greeter socket.

For a fresh development installation with no existing Niralis service or state:

```sh
./scripts/install-local.sh --restart
./scripts/smoke-installed.sh --ipc
sudo journalctl -u niralisd -f
```

`smoke-installed.sh` checks the installed paths, service, socket, and SELinux
labels. With `--ipc`, it additionally sends only the read-only `status` IPC
request as the `niralis` account by default; pass `--ipc-user USER` if the
configured greeter has another identity. It never authenticates, opens PAM,
allocates a VT, or launches a graphical session. Pass `--socket PATH` for a
non-default test socket. The installer runs the full workspace tests by
default; use `--skip-tests` only when they have already been run for the same
build.

Both installers refuse an existing Niralis installation or runtime/recovery
state before changing installed files. A safe upgrade requires a coordinated
admission freeze that is not yet implemented; no migration or downgrade is
performed. Do not remove runtime state to bypass this guard. The service uses
`systemd-tmpfiles` to create `/run/niralis-admission/records` and the two
root-only lock files are kept outside the service-owned `/run/niralis` tree.

### TrustedProfile staging (opt-in, off by default)

`./scripts/install-local.sh --trusted-profile` (and the matching
`install-vm.sh`/`deploy-vm.sh` flags) additionally installs
`niralis-capability-owner` and `niralis-profile-supervisor` to
`/usr/libexec/` and stages the reviewed I1.C candidate policy at
`/usr/share/niralis/i1c/candidate.policy` after verifying its SHA-256
against `selinux/i1c-offline/candidate.sha256`. Staging is all it does: it
never loads the candidate policy and never writes
`/etc/niralis/niralis.toml`. TrustedProfile dispatch requires the operator
to set `enabled = true` under `[profile_supervisor]` explicitly (with a
registered profile); absent that, sessions run traditionally and the gate
stays closed. Preview any installation without changes or privileges with
`--dry-run` on both installers.

## PAM Setup

The installers above install `config/pam/niralis` as `/etc/pam.d/niralis`.
Only when not using an installer, install that file manually before testing
the PAM backend. On openSUSE the example uses the common PAM stacks:

```text
auth     include common-auth
account  include common-account
password include common-password
session  include common-session
```

After installing the PAM file, run the daemon with `backend = "pam"` (the
default) and test with a real local user. Production sessions open a PAM
session in the worker and start the compositor; the mock backend exists only
for local smoke tests without PAM.
