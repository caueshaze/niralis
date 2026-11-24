#!/usr/bin/env bash
# Install a previously built Niralis release on a test VM. This script does
# not compile and does not overwrite /etc/niralis/niralis.toml.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/install-vm.sh --root RELEASE_ROOT [--no-restart]

RELEASE_ROOT must contain target/release/, systemd/niralisd.service, and
config/pam/niralis. The versioned PAM policy is installed at /etc/pam.d/niralis.
When SELinux is enabled, the versioned Niralis policy is installed and the
canonical runtime and executable paths are relabeled.
The script installs the canonical binaries, reloads systemd, and restarts
niralisd unless --no-restart is supplied.
EOF
}

die() { printf 'install-vm: %s\n' "$*" >&2; exit 1; }

release_root=''
restart=true
while (($#)); do
    case "$1" in
        --root) (($# >= 2)) || die '--root needs a value'; release_root=$2; shift ;;
        --no-restart) restart=false ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done

[[ -n "$release_root" ]] || { usage >&2; die '--root is required'; }
[[ -d "$release_root" ]] || die "release root does not exist: $release_root"
command -v sudo >/dev/null 2>&1 || die 'sudo is required'
# No reliable admission freeze exists for an already-installed daemon yet.
# Refuse all upgrades before changing users, services, files, or state.
for path in /usr/sbin/niralisd /usr/bin/niralisd /usr/bin/niralisctl /usr/local/bin/niralisctl \
    /usr/libexec/niralis-session-worker /usr/libexec/niralis-session-child /usr/libexec/niralis-session-probe \
    /etc/systemd/system/niralisd.service /usr/lib/systemd/system/niralisd.service \
    /etc/pam.d/niralis /usr/lib/tmpfiles.d/niralis.conf /etc/tmpfiles.d/niralis.conf \
    /run/niralis /run/niralis-admission /var/lib/niralis/recovery; do
    if sudo test -e "$path" || sudo test -L "$path"; then
        die "existing installation or state at $path; upgrade is not supported without a coordinated admission freeze"
    fi
done
load_state="$(sudo systemctl show niralisd.service -p LoadState --value)" || die 'cannot inspect existing service'
[[ "$load_state" == not-found ]] || die "existing service state $load_state; refusing upgrade"
if ! id niralis >/dev/null 2>&1; then
    sudo useradd --system --user-group \
        --home-dir /var/lib/niralis \
        --create-home \
        --shell /usr/sbin/nologin \
        niralis
fi

artifact_dir="$release_root/target/release"
for artifact in niralisd niralisctl niralis-session-worker niralis-session-child niralis-session-probe; do
    [[ -x "$artifact_dir/$artifact" ]] || die "missing executable: $artifact_dir/$artifact"
done
[[ -f "$release_root/systemd/niralisd.service" ]] || die 'missing systemd/niralisd.service'
[[ -f "$release_root/systemd/tmpfiles.d/niralis.conf" ]] || die 'missing tmpfiles configuration'
[[ -f "$release_root/config/pam/niralis" ]] || die 'missing config/pam/niralis'

sudo install -Dm0755 "$artifact_dir/niralisd" /usr/sbin/niralisd
sudo install -Dm0755 "$artifact_dir/niralisctl" /usr/bin/niralisctl
sudo install -Dm0755 "$artifact_dir/niralisctl" /usr/local/bin/niralisctl
sudo install -Dm0755 "$artifact_dir/niralis-session-worker" /usr/libexec/niralis-session-worker
sudo install -Dm0755 "$artifact_dir/niralis-session-child" /usr/libexec/niralis-session-child
sudo install -Dm0755 "$artifact_dir/niralis-session-probe" /usr/libexec/niralis-session-probe
sudo install -Dm0644 "$release_root/systemd/niralisd.service" /etc/systemd/system/niralisd.service
sudo install -Dm0644 "$release_root/systemd/tmpfiles.d/niralis.conf" /usr/lib/tmpfiles.d/niralis.conf
sudo install -Dm0644 "$release_root/config/pam/niralis" /etc/pam.d/niralis
sudo install -d -o root -g root -m 0700 /var/lib/niralis/recovery

selinux_mode="$(sudo getenforce 2>/dev/null || true)"
if [[ "$selinux_mode" == "Enforcing" || "$selinux_mode" == "Permissive" ]]; then
    [[ -f "$release_root/selinux/niralis.pp" ]] || die 'missing selinux/niralis.pp'
    [[ -f "$release_root/selinux/manage_default_contexts.py" ]] || die 'missing SELinux context manager'
    sudo semodule -l >/dev/null || die 'semodule is required on an SELinux VM'
    sudo restorecon -n /usr/sbin/niralisd >/dev/null || die 'restorecon is required on an SELinux VM'
    sudo semodule -i "$release_root/selinux/niralis.pp"
    sudo python3 "$release_root/selinux/manage_default_contexts.py" install
    relabel_paths=(
        /usr/sbin/niralisd
        /usr/libexec/niralis-session-worker
        /usr/libexec/niralis-session-child
        /usr/libexec/niralis-session-probe
        /var/lib/niralis
    )
    # RuntimeDirectory is created by systemd when niralisd starts. On a fresh
    # VM it is correctly absent at this point, so do not turn that expected
    # condition into a failed installation.
    [[ ! -e /run/niralis ]] || relabel_paths+=(/run/niralis)
    [[ ! -e /usr/bin/niralisd ]] || relabel_paths+=(/usr/bin/niralisd)
    [[ ! -e /etc/niralis ]] || relabel_paths+=(/etc/niralis)
    sudo restorecon -Rv "${relabel_paths[@]}"
fi

sudo systemctl daemon-reload
sudo systemctl enable niralisd.service
if "$restart"; then
    # This is a fresh-only installer. Never stop a concurrently started
    # daemon or remove runtime state: its admissions may already be active.
    if sudo systemctl is-active --quiet niralisd.service; then
        die 'service started concurrently; refusing to disturb active admissions'
    fi
    sudo systemctl start niralisd.service
fi
if ! "$restart"; then
    printf '%s\n' 'Installation completed; service not started (--no-restart).'
    exit 0
fi
sudo systemctl is-active --quiet niralisd.service

# The service has now created RuntimeDirectory and its sockets. Label the
# resulting runtime tree only after it exists.
if [[ "$selinux_mode" == "Enforcing" || "$selinux_mode" == "Permissive" ]]; then
    sudo matchpathcon -V /run/niralis /run/niralis-admission /run/niralis-admission/records /run/niralis/recovery-admin /run/niralis/recovery-admin/recovery.sock || die 'unexpected runtime SELinux context'
fi

socket=/run/niralis/niralisd.sock
for _ in {1..100}; do
    sudo test -S "$socket" && break
    sleep 0.1
done
if ! sudo test -S "$socket"; then
    sudo systemctl status niralisd.service --no-pager -l || true
    sudo journalctl -u niralisd.service -b -n 60 --no-pager || true
    die "Niralis socket was not ready: $socket"
fi

sudo stat -c '%A %a %U:%G %n' /run/niralis /run/niralis/niralisd.sock
sudo runuser -u niralis -- /usr/bin/niralisctl --socket /run/niralis/niralisd.sock status
printf '%s\n' 'VM installation completed.'
