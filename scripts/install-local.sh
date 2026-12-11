#!/usr/bin/env bash
# Build and install the locally checked-out Niralis tree into its canonical
# development layout. This script never overwrites /etc/niralis/niralis.toml.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/install-local.sh [options]

Builds and installs the release workspace:
  /usr/sbin/niralisd
  /usr/bin/niralisctl
  /usr/libexec/niralis-session-{worker,child,probe}

Options:
  --pull                    Run git pull --ff-only before validation/build.
                            Local changes are preserved; Git reports conflicts.
  --selinux                 Build and install the local SELinux policy.
  --no-selinux              Do not build, install, or relabel SELinux policy.
  --install-selinux-policy  Compatibility alias for --selinux.
  --skip-tests              Skip cargo test --workspace.
  --skip-format-check       Skip cargo fmt --all -- --check.
  --skip-build              Reuse existing target/release artifacts.
  --restart                 Restart niralisd after installation.
                            Do not use while a graphical session is active.
  --trusted-profile         Opt-in: also install niralis-capability-owner and
                            niralis-profile-supervisor to /usr/libexec and
                            stage the reviewed I1.C candidate policy at
                            /usr/share/niralis/i1c/candidate.policy.
                            Default off. Staging never loads the candidate
                            policy and never enables TrustedProfile; loading
                            and profile opt-in remain manual operator acts.
  --dry-run                 Print the installation plan and exit without
                            building, testing, or modifying anything.
  --interactive             Ask the options interactively.
  -h, --help                Show this help.

SELinux is not modified unless --selinux is supplied. The persistent ledger
directory is always provisioned as root:root with mode 0700. This installer
never creates or overwrites /etc/niralis/niralis.toml; TrustedProfile stays
disabled unless the operator sets enabled = true there explicitly.
EOF
}

die() {
    printf 'install-local: %s\n' "$*" >&2
    exit 1
}

pull=false
install_selinux=false
selinux_option_seen=false
run_tests=true
run_format_check=true
run_build=true
restart=false
trusted_profile=false
dry_run=false
interactive=false
arguments_supplied=$#

ask_yes_no() {
    local prompt=$1
    local default=$2
    local answer
    if [[ "$default" == true ]]; then
        read -r -p "$prompt [Y/n] " answer
        answer=${answer:-y}
    else
        read -r -p "$prompt [y/N] " answer
        answer=${answer:-n}
    fi
    [[ "$answer" =~ ^[Yy]([Ee][Ss])?$ ]]
}

interactive_menu() {
    printf '\nNiralis local installer\n\n'
    if ask_yes_no 'Executar git pull --ff-only?' false; then
        pull=true
    fi
    if ask_yes_no 'Instalar/recarregar política SELinux?' false; then
        install_selinux=true
    fi
    if ask_yes_no 'Executar cargo fmt --check?' true; then
        run_format_check=true
    else
        run_format_check=false
    fi
    if ask_yes_no 'Executar cargo test --workspace?' true; then
        run_tests=true
    else
        run_tests=false
    fi
    if ask_yes_no 'Compilar artefatos release?' true; then
        run_build=true
    else
        run_build=false
    fi
    if ask_yes_no 'Reiniciar niralisd agora?' false; then
        restart=true
    fi
    printf '\n'
}

while (($#)); do
    case "$1" in
        --pull) pull=true ;;
        --selinux|--install-selinux-policy)
            [[ "$selinux_option_seen" == false ]] || die "--selinux and --no-selinux are mutually exclusive"
            install_selinux=true
            selinux_option_seen=true
            ;;
        --no-selinux)
            [[ "$selinux_option_seen" == false ]] || die "--selinux and --no-selinux are mutually exclusive"
            install_selinux=false
            selinux_option_seen=true
            ;;
        --skip-tests) run_tests=false ;;
        --skip-format-check) run_format_check=false ;;
        --skip-build) run_build=false ;;
        --restart) restart=true ;;
        --trusted-profile) trusted_profile=true ;;
        --dry-run) dry_run=true ;;
        --interactive) interactive=true ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done

if [[ "$dry_run" == false ]] &&
    { [[ "$interactive" == true ]] ||
    [[ "$arguments_supplied" -eq 0 && -t 0 && -t 1 ]]; }; then
    interactive_menu
fi

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if [[ ! -f Cargo.toml || ! -d crates ]]; then
    die "not a Niralis repository: $repo_root"
fi

candidate_policy=target/i1c-offline/artifact/candidate.policy
expected_candidate_hash=''
[[ -f selinux/i1c-offline/candidate.sha256 ]] &&
    expected_candidate_hash="$(cat selinux/i1c-offline/candidate.sha256)"

check_trusted_profile_inputs() {
    local tp_artifact actual
    for tp_artifact in \
        target/release/niralis-capability-owner \
        target/release/niralis-profile-supervisor; do
        [[ -x "$tp_artifact" ]] ||
            die "TrustedProfile staging requires built artifact: $tp_artifact"
    done
    [[ -n "$expected_candidate_hash" ]] ||
        die 'missing versioned candidate hash: selinux/i1c-offline/candidate.sha256'
    [[ -f "$candidate_policy" ]] ||
        die "TrustedProfile staging requires the linked candidate at $candidate_policy (see selinux/i1c-offline/README.md); refusing to invent one"
    actual="$(sha256sum "$candidate_policy" | awk '{print $1}')" ||
        die 'cannot hash candidate policy artifact'
    [[ "$actual" == "$expected_candidate_hash" ]] ||
        die "candidate policy SHA-256 mismatch: got $actual, expected $expected_candidate_hash"
}

if "$dry_run"; then
    printf '%s\n' 'Niralis local installation plan (dry run; nothing will change):'
    printf '  pull=%s format_check=%s tests=%s build=%s restart=%s selinux=%s trusted_profile=%s\n' \
        "$pull" "$run_format_check" "$run_tests" "$run_build" "$restart" \
        "$install_selinux" "$trusted_profile"
    printf '%s\n' \
        '  install target/release/niralisd -> /usr/sbin/niralisd' \
        '  install target/release/niralisctl -> /usr/bin/niralisctl' \
        '  install target/release/niralis-session-worker -> /usr/libexec/niralis-session-worker' \
        '  install target/release/niralis-session-child -> /usr/libexec/niralis-session-child' \
        '  install target/release/niralis-session-probe -> /usr/libexec/niralis-session-probe' \
        '  install systemd/niralisd.service -> /etc/systemd/system/niralisd.service' \
        '  install systemd/tmpfiles.d/niralis.conf -> /usr/lib/tmpfiles.d/niralis.conf' \
        '  install config/pam/niralis -> /etc/pam.d/niralis' \
        '  install Niri session-environment drop-in -> /etc/systemd/user/niri.service.d/'
    if "$install_selinux"; then
        printf '%s\n' '  selinux: semodule -i selinux/niralis.pp (base policy only; I1.C candidate is never loaded here)'
    else
        printf '%s\n' '  selinux: skipped'
    fi
    if "$trusted_profile"; then
        check_trusted_profile_inputs
        printf '%s\n' \
            '  install target/release/niralis-capability-owner -> /usr/libexec/niralis-capability-owner' \
            '  install target/release/niralis-profile-supervisor -> /usr/libexec/niralis-profile-supervisor' \
            "  stage $candidate_policy -> /usr/share/niralis/i1c/candidate.policy (SHA-256 verified; NOT loaded)"
        printf '%s\n' '  trusted_profile: staged only; /etc/niralis/niralis.toml untouched, enabled remains false by default'
    else
        printf '%s\n' '  trusted_profile: skipped (no capability-owner/profile-supervisor/candidate staging)'
    fi
    printf '%s\n' 'Dry run complete: no build, no test, no privileged command, no modification.'
    exit 0
fi

if "$pull"; then
    command -v git >/dev/null 2>&1 || die "git is required by --pull"
    git pull --ff-only
fi

if "$run_format_check"; then
    cargo fmt --all -- --check
fi

if "$run_tests"; then
    cargo test --workspace
fi

if "$run_build"; then
    cargo build --release --workspace
fi

artifacts=(
    target/release/niralisd
    target/release/niralisctl
    target/release/niralis-session-worker
    target/release/niralis-session-child
    target/release/niralis-session-probe
)
for artifact in "${artifacts[@]}"; do
    [[ -f "$artifact" ]] || die "missing release artifact: $artifact; remove --skip-build or build it first"
    [[ -x "$artifact" ]] || die "release artifact is not executable: $artifact"
done
if "$trusted_profile"; then
    check_trusted_profile_inputs
fi

if ((EUID == 0)); then
    NI_PRIV=()
else
    command -v sudo >/dev/null 2>&1 || die "sudo is required when not running as root"
    NI_PRIV=(sudo)
fi
root=("${NI_PRIV[@]}")
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ -f "$script_dir/installer-common.sh" ]] || die 'missing installer-common.sh'
source "$script_dir/installer-common.sh"
NI_INSTALLER_NAME=install-local

[[ -f systemd/niralisd.service ]] || die 'missing systemd/niralisd.service'
[[ -f systemd/tmpfiles.d/niralis.conf ]] || die 'missing systemd/tmpfiles.d/niralis.conf'
[[ -f config/pam/niralis ]] || die 'missing config/pam/niralis'
[[ -f systemd/user/niri.service.d/90-niralis-session-environment.conf ]] ||
    die 'missing Niri user-service drop-in'
for tool in install getent useradd stat systemctl systemd-tmpfiles; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done
if "$restart"; then
    for tool in runuser journalctl; do
        command -v "$tool" >/dev/null 2>&1 || die "$tool is required for startup readiness/diagnostics"
    done
    ni_priv test -f /etc/niralis/niralis.toml ||
        die 'startup requested but /etc/niralis/niralis.toml is absent; refusing to create or overwrite it'
fi
if "$install_selinux"; then
    for tool in make semodule restorecon matchpathcon python3; do
        command -v "$tool" >/dev/null 2>&1 || die "$tool is required by --selinux"
    done
    [[ -f selinux/Makefile && -f selinux/manage_default_contexts.py ]] ||
        die 'SELinux policy sources and context manager are required'
    make -C selinux all
    [[ -s selinux/niralis.pp ]] || die 'compiled SELinux policy selinux/niralis.pp is missing'
    "${root[@]}" test -f /etc/selinux/targeted/contexts/default_contexts ||
        die 'SELinux default_contexts file required by context manager is absent'
    context_metadata="$("${root[@]}" stat -c '%F %u' /etc/selinux/targeted/contexts/default_contexts)" ||
        die 'cannot inspect SELinux default_contexts file'
    [[ "$context_metadata" == 'regular file 0' ]] ||
        die 'SELinux default_contexts must be a root-owned regular file'
fi

# Fail closed before replacing an existing installation: no admission-freeze
# protocol is available for coordinating with an older running daemon.
ni_check_fresh_install_guard || exit 1
if ni_path_exists /etc/systemd/user/niri.service.d/90-niralis-session-environment.conf; then
    die 'existing Niri user-service drop-in; refusing to overwrite it'
fi
ni_validate_account || exit 1
ni_validate_storage_ancestors || exit 1
account_present=$NI_ACCOUNT_PRESENT
if [[ "$account_present" == false ]]; then
    "${root[@]}" useradd --system --user-group --home-dir /nonexistent --no-create-home \
        --shell /usr/sbin/nologin niralis || die 'failed to create system account niralis'
    ni_validate_account || die 'new niralis account does not satisfy the account contract'
    [[ "$NI_ACCOUNT_PRESENT" == true ]] || die 'new niralis account is not visible through NSS'
fi

install_artifact() {
    local source=$1
    local destination=$2
    "${root[@]}" install -Dm0755 "$source" "$destination"
}

install_artifact target/release/niralisd /usr/sbin/niralisd
install_artifact target/release/niralisctl /usr/bin/niralisctl
install_artifact target/release/niralis-session-worker /usr/libexec/niralis-session-worker
install_artifact target/release/niralis-session-child /usr/libexec/niralis-session-child
install_artifact target/release/niralis-session-probe /usr/libexec/niralis-session-probe
if "$trusted_profile"; then
    install_artifact target/release/niralis-capability-owner /usr/libexec/niralis-capability-owner
    install_artifact target/release/niralis-profile-supervisor /usr/libexec/niralis-profile-supervisor
    "${root[@]}" install -Dm0644 "$candidate_policy" /usr/share/niralis/i1c/candidate.policy
fi
"${root[@]}" install -Dm0644 systemd/niralisd.service /etc/systemd/system/niralisd.service
"${root[@]}" install -Dm0644 systemd/tmpfiles.d/niralis.conf /usr/lib/tmpfiles.d/niralis.conf
"${root[@]}" install -Dm0644 config/pam/niralis /etc/pam.d/niralis
"${root[@]}" install -Dm0644 systemd/user/niri.service.d/90-niralis-session-environment.conf /etc/systemd/user/niri.service.d/90-niralis-session-environment.conf

"${root[@]}" install -d -o root -g root -m 0700 /var/lib/niralis /var/lib/niralis/recovery
if ! "${root[@]}" test -e /etc/niralis/profiles && ! "${root[@]}" test -L /etc/niralis/profiles; then
    "${root[@]}" install -d -o root -g root -m 0755 /etc/niralis/profiles
fi

if "$install_selinux"; then
    "${root[@]}" semodule -i selinux/niralis.pp
    "${root[@]}" python3 selinux/manage_default_contexts.py install
fi
"${root[@]}" systemd-tmpfiles --create /usr/lib/tmpfiles.d/niralis.conf
ni_validate_storage_metadata || exit 1

if "$install_selinux"; then
    relabel_paths=(
        /etc/niralis
        /run/niralis
        /run/niralis-admission
        /run/niralis-admission/records
        /var/lib/niralis
        /var/lib/niralis/recovery
        /usr/libexec/niralis-session-worker
        /usr/libexec/niralis-session-child
        /usr/libexec/niralis-session-probe
    )
    existing_relabel_paths=()
    for daemon_path in "${relabel_paths[@]}"; do
        if "${root[@]}" test -e "$daemon_path" && ! "${root[@]}" test -L "$daemon_path"; then
            existing_relabel_paths+=("$daemon_path")
        fi
    done
    "${root[@]}" restorecon -Rv "${existing_relabel_paths[@]}"
    "${root[@]}" matchpathcon -V "${existing_relabel_paths[@]}" || die 'unexpected SELinux context before startup'
else
    printf '%s\n' 'SELinux installation skipped (--no-selinux/default).'
fi

ledger_metadata="$("${root[@]}" stat -c '%U:%G %a' /var/lib/niralis/recovery)"
[[ "$ledger_metadata" == "root:root 700" ]] || die "unexpected ledger ownership or mode: $ledger_metadata"

"${root[@]}" systemctl daemon-reload

if "$restart"; then
    load_state="$("${root[@]}" systemctl show niralisd.service -p LoadState --value 2>/dev/null || true)"
    [[ "$load_state" == "loaded" ]] || die "niralisd.service is not loaded after daemon-reload (LoadState=${load_state:-unknown})"
    configured_exec="$("${root[@]}" systemctl show niralisd.service -p ExecStart --value)"
    if [[ "$configured_exec" != *"path=/usr/bin/setpriv "* ]] ||
        [[ "$configured_exec" != *"--inh-caps=-all -- /usr/sbin/niralisd --config /etc/niralis/niralis.toml"* ]]; then
        die "not restarting: niralisd.service ExecStart is overridden; inspect with systemctl cat niralisd.service"
    fi
    # reset-failed is only cleanup. A disabled unit can still be started
    # manually, so do not make this optional cleanup block installation.
    if ! "${root[@]}" systemctl reset-failed niralisd.service 2>/dev/null; then
        printf '%s\n' 'niralisd failed-state cleanup skipped; continuing with explicit service start.'
    fi
    if "${root[@]}" systemctl is-active --quiet niralisd.service; then
        die "service started concurrently; refusing to disturb active admissions"
    fi
    if ! "${root[@]}" systemctl start niralisd.service; then
        ni_report_start_failure 'systemctl start returned failure'
        die "niralisd failed to start"
    fi
    if ! ni_wait_for_ipc; then
        ni_report_start_failure "bounded IPC readiness check failed: ${NI_READINESS_ERROR:-unknown IPC error}"
        die "niralisd did not reach stable, valid IPC readiness"
    fi
fi

printf 'Niralis installation complete.\n'
printf 'Installed worker: %s\n' /usr/libexec/niralis-session-worker
printf 'Ledger directory: %s\n' /var/lib/niralis/recovery
printf 'Ledger ownership/mode: %s\n' "$ledger_metadata"
printf 'SELinux: %s\n' "$([[ "$install_selinux" == true ]] && printf enabled || printf skipped)"
if "$trusted_profile"; then
    printf '%s\n' 'TrustedProfile: staged capability-owner/profile-supervisor and candidate policy (NOT loaded, NOT enabled).'
    printf '%s\n' 'Activation remains manual: load the candidate policy under separate authorization and set enabled = true in /etc/niralis/niralis.toml explicitly.'
else
    printf '%s\n' 'TrustedProfile: not staged (default).'
fi
if "$restart"; then
    printf '%s\n' 'Service restart requested; inspect with: systemctl status niralisd.service --no-pager -l'
else
    printf '%s\n' 'Service was not restarted. Use --restart only with no active graphical session.'
fi
