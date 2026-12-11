#!/usr/bin/env bash
# Install a previously built fresh Niralis release on an isolated test VM.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/install-vm.sh --root RELEASE_ROOT [--no-restart]
       [--trusted-profile] [--dry-run]

RELEASE_ROOT contains target/release/, systemd/, config/pam/, and (when
SELinux is enabled) the compiled SELinux policy and context manager.
Existing installations and state are refused; upgrades are unsupported.

--trusted-profile (default off) also installs niralis-capability-owner and
niralis-profile-supervisor and stages the reviewed I1.C candidate policy
from RELEASE_ROOT/target/i1c-offline/artifact/candidate.policy, verifying
its SHA-256 against the versioned candidate.sha256. Staging never loads
the candidate and never enables TrustedProfile.
--dry-run prints the plan and exits without any privileged command.
EOF
}

die() { printf 'install-vm: %s\n' "$*" >&2; exit 1; }
release_root=''
restart=true
trusted_profile=false
dry_run=false
while (($#)); do
    case "$1" in
        --root) (($# >= 2)) || die '--root needs a value'; release_root=$2; shift ;;
        --no-restart) restart=false ;;
        --trusted-profile) trusted_profile=true ;;
        --dry-run) dry_run=true ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done
[[ -n "$release_root" ]] || { usage >&2; die '--root is required'; }
[[ -d "$release_root" ]] || die "release root does not exist: $release_root"

candidate_policy="$release_root/target/i1c-offline/artifact/candidate.policy"
expected_candidate_hash=''
[[ -f "$release_root/selinux/i1c-offline/candidate.sha256" ]] &&
    expected_candidate_hash="$(cat "$release_root/selinux/i1c-offline/candidate.sha256")"

check_trusted_profile_inputs() {
    local tp_artifact actual
    for tp_artifact in niralis-capability-owner niralis-profile-supervisor; do
        [[ -x "$release_root/target/release/$tp_artifact" ]] ||
            die "TrustedProfile staging requires built artifact: $release_root/target/release/$tp_artifact"
    done
    [[ -n "$expected_candidate_hash" ]] ||
        die 'missing versioned candidate hash in release root: selinux/i1c-offline/candidate.sha256'
    [[ -f "$candidate_policy" ]] ||
        die "TrustedProfile staging requires the linked candidate at $candidate_policy; refusing to invent one"
    actual="$(sha256sum "$candidate_policy" | awk '{print $1}')" ||
        die 'cannot hash candidate policy artifact'
    [[ "$actual" == "$expected_candidate_hash" ]] ||
        die "candidate policy SHA-256 mismatch: got $actual, expected $expected_candidate_hash"
}

if "$dry_run"; then
    printf '%s\n' 'Niralis VM installation plan (dry run; nothing will change):'
    printf '  root=%s restart=%s trusted_profile=%s\n' "$release_root" "$restart" "$trusted_profile"
    for artifact in niralisd niralisctl niralis-session-worker niralis-session-child niralis-session-probe; do
        [[ -x "$release_root/target/release/$artifact" ]] ||
            die "missing executable: $release_root/target/release/$artifact"
        printf '  install target/release/%s -> system layout\n' "$artifact"
    done
    printf '%s\n' \
        '  install systemd unit, tmpfiles, PAM; provision niralis account and /var/lib/niralis (0700)' \
        '  selinux: base niralis.pp only when Enforcing/Permissive (inspected at install time; I1.C candidate never loaded here)'
    if "$trusted_profile"; then
        check_trusted_profile_inputs
        printf '%s\n' \
            '  install target/release/niralis-capability-owner -> /usr/libexec/niralis-capability-owner' \
            '  install target/release/niralis-profile-supervisor -> /usr/libexec/niralis-profile-supervisor' \
            '  stage candidate.policy -> /usr/share/niralis/i1c/candidate.policy (SHA-256 verified; NOT loaded)'
    else
        printf '%s\n' '  trusted_profile: skipped (no capability-owner/profile-supervisor/candidate staging)'
    fi
    printf '%s\n' 'Dry run complete: no privileged command and no modification.'
    exit 0
fi

command -v sudo >/dev/null 2>&1 || die 'sudo is required'
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
[[ -f "$script_dir/installer-common.sh" ]] || die 'missing installer-common.sh'
source "$script_dir/installer-common.sh"
NI_INSTALLER_NAME=install-vm
NI_PRIV=(sudo)

artifact_dir="$release_root/target/release"
artifacts=(
    niralisd niralisctl niralis-session-worker niralis-session-child niralis-session-probe
)
for artifact in "${artifacts[@]}"; do
    [[ -f "$artifact_dir/$artifact" && -x "$artifact_dir/$artifact" ]] ||
        die "missing executable: $artifact_dir/$artifact"
done
if "$trusted_profile"; then
    check_trusted_profile_inputs
fi
[[ -f "$release_root/systemd/niralisd.service" ]] || die 'missing systemd/niralisd.service'
[[ -f "$release_root/systemd/tmpfiles.d/niralis.conf" ]] || die 'missing systemd/tmpfiles.d/niralis.conf'
[[ -f "$release_root/config/pam/niralis" ]] || die 'missing config/pam/niralis'
command -v install >/dev/null 2>&1 || die 'install is required'
command -v getent >/dev/null 2>&1 || die 'getent is required'
command -v useradd >/dev/null 2>&1 || die 'useradd is required'
command -v stat >/dev/null 2>&1 || die 'stat is required'
command -v systemctl >/dev/null 2>&1 || die 'systemctl is required'
command -v systemd-tmpfiles >/dev/null 2>&1 || die 'systemd-tmpfiles is required'
command -v getenforce >/dev/null 2>&1 || die 'getenforce is required to inspect SELinux mode'
if "$restart"; then
    command -v runuser >/dev/null 2>&1 || die 'runuser is required for IPC readiness'
    command -v journalctl >/dev/null 2>&1 || die 'journalctl is required for startup diagnostics'
    sudo test -f /etc/niralis/niralis.toml ||
        die 'startup requested but /etc/niralis/niralis.toml is absent; refusing to create or overwrite it'
fi
selinux_mode="$(sudo getenforce 2>/dev/null)" || die 'cannot inspect SELinux mode'
if [[ "$selinux_mode" == Enforcing || "$selinux_mode" == Permissive ]]; then
    [[ -s "$release_root/selinux/niralis.pp" ]] || die 'missing compiled selinux/niralis.pp'
    [[ -f "$script_dir/check-selinux-package.py" ]] || die 'missing SELinux package checker'
    command -v semodule_unpackage >/dev/null 2>&1 || die 'semodule_unpackage is required'
    python3 "$script_dir/check-selinux-package.py" "$release_root/selinux/niralis.pp" ||
        die 'compiled SELinux policy lacks required file contexts'
    [[ -f "$release_root/selinux/manage_default_contexts.py" ]] || die 'missing SELinux context manager'
    for tool in semodule restorecon matchpathcon python3; do
        command -v "$tool" >/dev/null 2>&1 || die "$tool is required by SELinux installation"
    done
    sudo semodule -l >/dev/null || die 'semodule is unavailable on this SELinux VM'
    sudo test -f /etc/selinux/targeted/contexts/default_contexts ||
        die 'SELinux default_contexts file required by context manager is absent'
    context_metadata="$(sudo stat -c '%F %u' /etc/selinux/targeted/contexts/default_contexts)" ||
        die 'cannot inspect SELinux default_contexts file'
    [[ "$context_metadata" == 'regular file 0' ]] ||
        die 'SELinux default_contexts must be a root-owned regular file'
fi

# Read-only preflight completes before user, directory, or service mutation.
ni_check_fresh_install_guard || exit 1
ni_validate_account || exit 1
ni_validate_storage_ancestors || exit 1
account_present=$NI_ACCOUNT_PRESENT

if [[ "$account_present" == false ]]; then
    sudo useradd --system --user-group --home-dir /nonexistent --no-create-home \
        --shell /usr/sbin/nologin niralis || die 'failed to create system account niralis'
    ni_validate_account || die 'new niralis account does not satisfy the account contract'
    [[ "$NI_ACCOUNT_PRESENT" == true ]] || die 'new niralis account is not visible through NSS'
fi

sudo install -Dm0755 "$artifact_dir/niralisd" /usr/sbin/niralisd
sudo install -Dm0755 "$artifact_dir/niralisctl" /usr/bin/niralisctl
sudo install -Dm0755 "$artifact_dir/niralisctl" /usr/local/bin/niralisctl
sudo install -Dm0755 "$artifact_dir/niralis-session-worker" /usr/libexec/niralis-session-worker
sudo install -Dm0755 "$artifact_dir/niralis-session-child" /usr/libexec/niralis-session-child
sudo install -Dm0755 "$artifact_dir/niralis-session-probe" /usr/libexec/niralis-session-probe
if "$trusted_profile"; then
    sudo install -Dm0755 "$artifact_dir/niralis-capability-owner" /usr/libexec/niralis-capability-owner
    sudo install -Dm0755 "$artifact_dir/niralis-profile-supervisor" /usr/libexec/niralis-profile-supervisor
    sudo install -Dm0644 "$candidate_policy" /usr/share/niralis/i1c/candidate.policy
fi
sudo install -Dm0644 "$release_root/systemd/niralisd.service" /etc/systemd/system/niralisd.service
sudo install -Dm0644 "$release_root/systemd/tmpfiles.d/niralis.conf" /usr/lib/tmpfiles.d/niralis.conf
sudo install -Dm0644 "$release_root/config/pam/niralis" /etc/pam.d/niralis
sudo install -d -o root -g root -m 0700 /var/lib/niralis /var/lib/niralis/recovery
if ! sudo test -e /etc/niralis/profiles && ! sudo test -L /etc/niralis/profiles; then
    sudo install -d -o root -g root -m 0755 /etc/niralis/profiles
fi

if [[ "$selinux_mode" == Enforcing || "$selinux_mode" == Permissive ]]; then
    sudo semodule -i "$release_root/selinux/niralis.pp"
    sudo python3 "$release_root/selinux/manage_default_contexts.py" install
fi

sudo systemd-tmpfiles --create /usr/lib/tmpfiles.d/niralis.conf
ni_validate_storage_metadata || exit 1

if [[ "$selinux_mode" == Enforcing || "$selinux_mode" == Permissive ]]; then
    relabel_paths=(/usr/sbin/niralisd /usr/libexec/niralis-session-worker
        /usr/libexec/niralis-session-child /usr/libexec/niralis-session-probe
        /var/lib/niralis /var/lib/niralis/recovery
        /run/niralis-admission /run/niralis-admission/records)
    for optional_path in /usr/bin/niralisd /etc/niralis /run/niralis; do
        if sudo test -e "$optional_path" && ! sudo test -L "$optional_path"; then
            relabel_paths+=("$optional_path")
        fi
    done
    sudo restorecon -Rv "${relabel_paths[@]}"
    sudo matchpathcon -V "${relabel_paths[@]}" || die 'unexpected SELinux context before startup'
fi

sudo systemctl daemon-reload
sudo systemctl enable niralisd.service
if "$restart"; then
    if sudo systemctl is-active --quiet niralisd.service; then
        die 'service started concurrently; refusing to disturb active admissions'
    fi
    if ! sudo systemctl start niralisd.service; then
        ni_report_start_failure 'systemctl start returned failure'
        die 'niralisd failed to start'
    fi
    if ! ni_wait_for_ipc; then
        ni_report_start_failure "bounded IPC readiness check failed: ${NI_READINESS_ERROR:-unknown IPC error}"
        die 'niralisd did not reach stable, valid IPC readiness'
    fi
    if [[ "$selinux_mode" == Enforcing || "$selinux_mode" == Permissive ]]; then
        sudo matchpathcon -V /run/niralis /run/niralis/niralisd.sock /run/niralis/recovery-admin /run/niralis/recovery-admin/recovery.sock ||
            { ni_report_start_failure 'runtime SELinux context verification failed'; die 'unexpected runtime SELinux context'; }
    fi
    sudo stat -c '%A %a %U:%G %n' /run/niralis /run/niralis/niralisd.sock
    sudo runuser -u niralis -- /usr/bin/niralisctl --socket /run/niralis/niralisd.sock status
fi
printf '%s\n' 'VM installation completed.'
if "$trusted_profile"; then
    printf '%s\n' 'TrustedProfile: staged capability-owner/profile-supervisor and candidate policy (NOT loaded, NOT enabled). Activation remains a manual operator act under separate authorization.'
else
    printf '%s\n' 'TrustedProfile: not staged (default).'
fi
