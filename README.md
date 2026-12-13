# Niralis

Niralis is a Wayland-first display manager written in Rust, with real PAM
authentication and worker-launched graphical sessions (logind/VT). Sessions
run traditionally by default; an opt-in TrustedProfile path (capability
owner + profile supervisor, verified executable handoff) stays disabled
unless the operator enables it explicitly. See "TrustedProfile staging"
below and [selinux/README.md](selinux/README.md).

## Documentation

- [docs/security.md](docs/security.md): Niralisd security notes — trust
  boundaries, launch/PAM/SELinux guarantees and known limitations.
- [selinux/README.md](selinux/README.md): SELinux policy build/install, the
  I1.C offline TrustedProfile candidate, its durable reproduction
  procedure and pinned-input provenance (merged from the former
  `selinux/i1c-offline/README.md` and `selinux/i1c-offline/PROVENANCE.md`).
- "Recovery administration" and "Previous-boot reboot validation" below:
  merged from the former `docs/recovery-administration.md` and
  `docs/a3-4-3c-reboot-validation.md`.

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
see [Recovery administration](#recovery-administration) below. It is not a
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

## Recovery administration

`niralisctl recovery ...` is the root-only control plane used after a
supervisor recovery reaches the legacy `vt_disallocate_busy` quarantine. It
is an incident/recovery interface, not a normal login or greeter API, and
the public greeter socket does not expose these operations. It connects
only to the local administrative socket
`/run/niralis/recovery-admin/recovery.sock`; the daemon validates
`SO_PEERCRED` and accepts recovery administration only from UID 0. The
administrative protocol is version 2: CLI and daemon must match exactly, a
v2 daemon rejects v1 requests before dispatch, and a v2 CLI never retries
using v1. Install daemon and CLI together as one coordinated revision.

Inspect a quarantined record without changing state (seat, record ID and
sequence are exact inputs; a record is never selected heuristically):

```sh
sudo find /var/lib/niralis/recovery -maxdepth 1 -type f -name '*.json' -print
sudo niralisctl recovery inspect-vt --seat seat0 --record-id RECORD_ID
sudo niralisctl recovery inspect-vt --seat seat0 --record-id RECORD_ID --json
```

The output includes the durable sequence, operation ledger, original EBUSY
provenance, and bounded administrative-attempt history. There is no
startup, timer, background, or holder-disappearance retry. Each explicit
retry authorizes one exact, identity-bound attempt; it never issues
`VT_DISALLOCATE` (the legacy command name is retained for protocol
compatibility; the conservative policy restores terminal context and
retains the kernel VT structure for reuse):

```sh
sudo niralisctl recovery retry-vt-disallocate \
  --seat seat0 \
  --record-id RECORD_ID \
  --record-sequence SEQUENCE
```

Before persisting an intent or restoring terminal state, Niralis
revalidates same boot, quarantine reason, durable payload cleanup,
worker/launcher/session absence, systemd/logind authority, VT foreground
state, target identity, and the recovery boundary. A failed precondition
is persisted as `Rejected` when appropriate and does not restore state or
release the seat. A crash after a persisted intent is `Indeterminate`; a
later command requires the exact `--acknowledge-indeterminate ATTEMPT_ID`.
`RetryAccepted` means the daemon accepted and durably recorded the attempt;
it does not mean finalization completed or the seat was released — inspect
the record for the final operation and seat state. Do not repeat a command
after `EBUSY`, `Rejected`, or `Indeterminate` merely because time passed;
inspect the durable result and resolve the external cause first.

Recovery ledgers use format v4 for new records. The current reader accepts
v1, v2, v3 and v4; reading an older record does not rewrite it. A deliberate
update that records the `Retained` outcome upgrades a v3 record to v4.
`Confirmed` keeps its historical meaning (a completed prior ioctl) and is
not reinterpreted as retention. Invalid and future-version records are
preserved and cause fail-closed quarantine; historical destructive
operations are never replayed during ledger loading or update. Downgrade
is unsupported: do not run an older daemon against a ledger written by a
newer one.

For legacy `EBUSY` records, the daemon collects bounded, read-only
provenance: active VT, target major/minor identity, visible holders,
PID/starttime/UID/FD, optional executable/cgroup metadata, and inspection
failures, revalidated against PID reuse. `TargetStillForeground`,
`VisibleUserspaceHolder`, and `MultipleVisibleUserspaceHolders` are
observed facts. `KernelBusyUnattributed` means inspection completed
without a visible userspace holder; it does not claim a kernel cause.
`InspectionUnavailable` is not evidence that no holder exists: the seat
remains quarantined and a retry is blocked. Niralis never kills a holder,
closes another process's FD, invokes `TIOCVHANGUP`/`vhangup`, or issues
`VT_DISALLOCATE`. On a confirmed explicit retry the durable order is
`AdminIntentPersisted` → VT context restored (descriptor closed, structure
retained) → `RecoveryFinalizationConfirmed` → `RecordResolved` →
`RuntimeReleaseConfirmed` → `RecordRemoved` → `SeatFree`. If runtime
release fails, the record remains durable and the seat remains quarantined.
The original startup `Failed(errno=16)` is preserved; later administrative
attempts are recorded separately.

On enforcing hosts the Niralis SELinux policy must be current (see
[selinux/README.md](selinux/README.md)); install it through the repository
build, never by generating a local `audit2allow` module. An AVC or
`InspectionUnavailable` is fail-closed: do not retry until the specific
denied read-only observation is understood and the checked-in policy has
been updated. The root-only sacrificial-VT harness is separate from
production state and compiles Cargo as the normal user before running only
the precompiled test binary through sudo:

```sh
./scripts/run-vt-integration-test-root.sh
```

It refuses an active Niralis daemon/session, payload scope, production
ledger, unsafe harness/helper, or unavailable VT/procfs, and never runs
`sudo cargo`.

## Previous-boot reboot validation

The fixture harness validates each durable previous-boot boundary in a
fresh child process. It uses `NIRALIS_PREVIOUS_BOOT_FAILPOINT` and exits
with status `86` immediately after the selected durable write; the next
child opens the same recovery directory and resumes from the journal,
never reusing coordinator memory. Supported failpoints:
`before_resolution_intent`, `after_not_replayed`, `after_resolution_intent`,
`after_historical_resolved`, `after_runtime_release_intent`,
`after_runtime_release_confirmed`, `before_unlink`,
`after_unlink_before_receipt`, `after_removal_receipt`, and
`before_seat_free`. Run it with:

```text
cargo test -p niralis-session --lib \
  launcher::recovery::previous_boot_finalization::process_tests::process_restarts_resume_each_previous_boot_failpoint \
  -- --nocapture
```

The harness checks that old operations remain `NotReplayed`, sequences do
not regress, the record remains present until exact removal, a removed
record is not recreated, and `FreePublished` is the final journal stage.
Journal/ledger divergence, replaced inodes, abandoned temporary files, and
duplicate journal candidates are rejected and remain quarantined.

Physical reboot smoke is separate and explicit. On a suitable host, after
the automated gate is green: create one controlled session, stop at each
fixture-safe failpoint, verify the record and journal on disk, reboot
normally, and confirm startup performs only historical finalization — no
systemd Kill/Unref, process signal, `TerminateSession`, VT activation,
`VT_DISALLOCATE`, or `TIOCVHANGUP` — with `NotReplayed` entries, exact
record removal, and Seat Free as the last event; then confirm a new login
succeeds only after the final historical completion. Never simulate the
physical reboot by calling another coordinator function in the same
process; if no suitable host is available, report the physical smoke as
pending rather than claiming reboot evidence. The two interrupted cases
(`after_historical_resolved`, `after_runtime_release_confirmed`) use the
separate `niralisd-smoke` binary through
`scripts/install-previous-boot-smoke.sh` and
`scripts/previous-boot-physical-smoke.sh` (see their `usage` output),
which keep all state under `/var/lib/niralis-smoke/<run-id>/`, never touch
the production ledger, and never reboot automatically. The harness is
compiled only with `supervisor-test-fixtures`, refuses a SameBoot record
before the launcher is constructed, rejects `NIRALIS_TEST_BOOT_ID` (the
physical boot identity must come from `/proc/sys/kernel/random/boot_id`),
and on the second boot must show `historical_finalization_resumed`, the
four seeded `historical_operation_not_replayed` entries, exact record
removal, and `seat_free_after_historical_completion`.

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
