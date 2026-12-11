#!/usr/bin/env bash
# Shared, read-only preflight and post-provision checks for the versioned
# installers. Callers define NI_PRIV as either (sudo) or an empty array.
set -euo pipefail

ni_priv() { "${NI_PRIV[@]}" "$@"; }

ni_die() {
    printf '%s: %s\n' "${NI_INSTALLER_NAME:-installer}" "$*" >&2
    return 1
}

ni_path_exists() {
    ni_priv test -e "$1" || ni_priv test -L "$1"
}

ni_check_fresh_install_guard() {
    local path
    for path in /usr/sbin/niralisd /usr/bin/niralisd /usr/bin/niralisctl /usr/local/bin/niralisctl \
        /usr/libexec/niralis-session-worker /usr/libexec/niralis-session-child /usr/libexec/niralis-session-probe \
        /usr/libexec/niralis-capability-owner /usr/libexec/niralis-profile-supervisor \
        /usr/share/niralis/i1c/candidate.policy \
        /etc/systemd/system/niralisd.service /usr/lib/systemd/system/niralisd.service \
        /etc/pam.d/niralis /usr/lib/tmpfiles.d/niralis.conf /etc/tmpfiles.d/niralis.conf \
        /run/niralis /run/niralis-admission /var/lib/niralis /var/lib/niralis/recovery; do
        if ni_path_exists "$path"; then
            ni_die "existing installation or state at $path; upgrade is not supported without a coordinated admission freeze"
            return 1
        fi
    done
    local load_state
    load_state="$(ni_priv systemctl show niralisd.service -p LoadState --value)" ||
        { ni_die 'cannot inspect existing service'; return 1; }
    [[ "$load_state" == not-found ]] ||
        { ni_die "existing service state $load_state; refusing upgrade"; return 1; }
}

ni_validate_account() {
    local entry name password uid gid gecos home shell extra group_entry group_name group_password group_gid group_members
    if ! entry="$(ni_priv getent passwd niralis)"; then
        NI_ACCOUNT_PRESENT=false
        return 0
    fi
    IFS=: read -r name password uid gid gecos home shell extra <<< "$entry"
    [[ "$name" == niralis && -z "${extra:-}" && "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ ]] ||
        { ni_die 'existing niralis account has malformed passwd entry'; return 1; }
    [[ "$uid" -gt 0 && "$gid" -gt 0 && "$home" == /nonexistent && "$shell" == /usr/sbin/nologin ]] ||
        { ni_die 'existing niralis account is incompatible; refusing to modify it'; return 1; }
    group_entry="$(ni_priv getent group "$gid")" ||
        { ni_die 'existing niralis primary group is missing'; return 1; }
    IFS=: read -r group_name group_password group_gid group_members <<< "$group_entry"
    [[ "$group_name" == niralis && "$group_gid" == "$gid" ]] ||
        { ni_die 'existing niralis primary group is incompatible; refusing to modify it'; return 1; }
    NI_ACCOUNT_PRESENT=true
}

ni_validate_storage_ancestors() {
    local path value mode
    for path in / /var /var/lib /run; do
        if ni_priv test -L "$path"; then ni_die "storage ancestor is a symlink: $path"; return 1; fi
        value="$(ni_priv stat -c '%F %u:%g %a' "$path")" || { ni_die "cannot inspect ancestor $path"; return 1; }
        [[ "$value" == "directory 0:0 "* ]] || { ni_die "unsafe storage ancestor $path ($value)"; return 1; }
        mode=${value##* }
        (( (8#$mode & 0022) == 0 )) || { ni_die "writable storage ancestor $path ($value)"; return 1; }
    done
}

ni_validate_storage_metadata() {
    local path value expected
    ni_validate_storage_ancestors || return 1
    for path in /var/lib/niralis /var/lib/niralis/recovery /run/niralis-admission /run/niralis-admission/records; do
        if ni_priv test -L "$path"; then ni_die "protected directory is a symlink: $path"; return 1; fi
        value="$(ni_priv stat -c '%F %u:%g %a' "$path")" || { ni_die "cannot inspect protected directory $path"; return 1; }
        expected='directory 0:0 700'
        [[ "$value" == "$expected" ]] || { ni_die "unsafe protected directory $path ($value)"; return 1; }
    done
}

ni_wait_for_ipc() {
    local socket=/run/niralis/niralisd.sock output attempt
    NI_READINESS_ERROR='systemd service or socket is not available'
    for attempt in {1..100}; do
        if ni_priv systemctl is-active --quiet niralisd.service && ni_priv test -S "$socket"; then
            if output="$(ni_priv runuser -u niralis -- /usr/bin/niralisctl --socket "$socket" status 2>&1)"; then
                if [[ "$output" == version:* && "$output" == *$'\nsocket: '* ]]; then
                    sleep 0.2
                    if ni_priv systemctl is-active --quiet niralisd.service &&
                        ni_priv test -S "$socket"; then
                        if output="$(ni_priv runuser -u niralis -- /usr/bin/niralisctl --socket "$socket" status 2>&1)" &&
                            [[ "$output" == version:* && "$output" == *$'\nsocket: '* ]]; then
                            return 0
                        else
                            NI_READINESS_ERROR=${output:-'second IPC status request failed'}
                        fi
                    fi
                else
                    NI_READINESS_ERROR="$output"
                fi
            else
                NI_READINESS_ERROR="$output"
            fi
        fi
        sleep 0.1
    done
    return 1
}

ni_report_start_failure() {
    local cause=$1
    printf '%s: startup failed: %s\n' "${NI_INSTALLER_NAME:-installer}" "$cause" >&2
    ni_priv systemctl status niralisd.service --no-pager -l >&2 || true
    ni_priv journalctl -u niralisd.service -b -n 60 --no-pager >&2 || true
}
