#!/usr/bin/env bash
# Prepared for a separately authorized disposable VM; never run on the host.
set -euo pipefail
probe=${1:-}
[[ $# == 2 && $2 == --ack-disposable-guest && $probe == /* && -x $probe ]] || {
    printf 'usage: %s /absolute/path/to/i1a_rootowned_probe --ack-disposable-guest\n' "$0" >&2; exit 2;
}
[[ $(id -u) == 0 ]] || { echo 'guest root required' >&2; exit 2; }
systemd-detect-virt --vm --quiet || { echo 'not a detected VM; refusing' >&2; exit 2; }
[[ ${NIRALIS_I1A_DISPOSABLE_GUEST:-} == yes ]] || { echo 'set NIRALIS_I1A_DISPOSABLE_GUEST=yes after verifying the overlay' >&2; exit 2; }
for command in getfacl setfacl sha256sum timeout mount umount findmnt date tr grep stat; do
    command -v "$command" >/dev/null || { echo "missing $command" >&2; exit 2; }
done
script_context=$(tr -d '\000' <"/proc/$$/attr/current")
runner=("$probe")
expected_probe_context=$script_context
if [[ ${NIRALIS_I1A_RUNCON:-0} == 1 ]]; then
    for command in runcon getenforce; do
        command -v "$command" >/dev/null || { echo "$command unavailable" >&2; exit 2; }
    done
    [[ $(getenforce) == Enforcing ]] || { echo 'SELinux must be Enforcing' >&2; exit 2; }
    # runcon executes the first operand after the context. The util-linux
    # implementation in the supported guest does not treat `--` specially.
    runner=(runcon system_u:system_r:niralis_t:s0 "$probe")
    expected_probe_context=system_u:system_r:niralis_t:s0
fi
[[ -d /etc/niralis/profiles && ! -L /etc/niralis/profiles ]] || { echo 'profile root absent or symlink' >&2; exit 2; }
test_dir=$(mktemp -d /etc/niralis/profiles/i1a-lab.XXXXXXXX)
desktop_dir=$(mktemp -d /etc/niralis/i1a-desktop.XXXXXXXX)
bound=false
cleanup() {
    if "$bound" && ! umount "$test_dir/mounted"; then
        echo "FAILED to unmount; preserving $test_dir and $desktop_dir for manual cleanup" >&2
        return 1
    fi
    rm -rf -- "$test_dir" "$desktop_dir"
}
trap cleanup EXIT
chmod 0755 "$test_dir" "$desktop_dir"
printf '[Desktop Entry]\nType=Application\nName=I1A lab\nExec=/usr/bin/true\n' > "$desktop_dir/i1a.desktop"
chmod 0644 "$desktop_dir/i1a.desktop"
profile=$test_dir/profile.json
printf '%s\n' '{"version":1,"id":"i1a-lab","executable":"/usr/bin/true","argv":["/usr/bin/true"]}' > "$profile"
chmod 0644 "$profile"
if command -v restorecon >/dev/null; then restorecon -RF "$test_dir" "$desktop_dir"; fi
expect_reject() {
    local label=$1 cause=$2 candidate=$3 output status
    printf 'case_begin=%s expected_cause=%s time=%s shell_context=%s mode=%s acl=\n' \
        "$label" "$cause" "$(date --iso-8601=ns)" "$script_context" "$(stat -c %a "$candidate")"
    getfacl -cp "$candidate"
    set +e
    output=$(timeout 15s "${runner[@]}" "$desktop_dir" "$candidate" 2>&1)
    status=$?
    set -e
    printf 'case_end=%s time=%s status=%d output=%s\n' "$label" "$(date --iso-8601=ns)" "$status" "$output"
    grep -Fx "probe_context=$expected_probe_context" <<<"$output" || {
        echo "$label did not execute the probe in the expected process context" >&2; exit 1;
    }
    [[ $status != 0 && $status != 124 && $status != 137 && $output == *SessionSelectionChanged* ]] || {
        echo "$label failed: accepted, timed out, or failed for another reason" >&2; exit 1;
    }
}
expect_positive() {
    local label=$1 cause=$2 candidate=$3 output expected_profile expected_exe
    expected_profile=$(sha256sum "$candidate" | cut -d' ' -f1)
    expected_exe=$(sha256sum /usr/bin/true | cut -d' ' -f1)
    printf 'case_begin=%s expected_cause=%s time=%s shell_context=%s mode=%s acl=\n' \
        "$label" "$cause" "$(date --iso-8601=ns)" "$script_context" "$(stat -c %a "$candidate")"
    getfacl -cp "$candidate"
    output=$(timeout 15s "${runner[@]}" "$desktop_dir" "$candidate")
    printf 'case_end=%s time=%s output=%s\n' "$label" "$(date --iso-8601=ns)" "$output"
    grep -Fx "probe_context=$expected_probe_context" <<<"$output"
    grep -Fx "profile_sha256=$expected_profile" <<<"$output"
    grep -Fx "executable_sha256=$expected_exe" <<<"$output"
}
echo '--- guest state ---'
uname -a
id
printf 'script_context=%s\n' "$script_context"
if command -v getenforce >/dev/null; then getenforce; fi
ls -Zd /etc/niralis /etc/niralis/profiles "$test_dir" "$profile" /usr/bin/true
systemd-detect-virt --vm
stat -c '%n uid=%u gid=%g mode=%a links=%h dev=%d inode=%i' / /etc /etc/niralis /etc/niralis/profiles "$test_dir" "$profile" /usr/bin/true
getfacl -p / /etc /etc/niralis /etc/niralis/profiles "$test_dir" "$profile" /usr/bin/true
findmnt -T "$profile"
findmnt -T /usr/bin/true
cat /proc/self/uid_map /proc/self/gid_map
expect_positive positive-control mode-and-acl-clean "$profile"
chmod 0664 "$profile"
expect_reject writable-mode mode-bits-only "$profile"
chmod 0644 "$profile"
setfacl -m u:65534:rw,m::r "$profile"
[[ $(stat -c %a "$profile") == 644 ]] || { echo 'masked ACL control changed unexpected mode' >&2; exit 1; }
expect_positive masked-named-write-control named-write-masked-by-read-only-ACL-mask "$profile"
setfacl -b "$profile"
chmod 0644 "$profile"
chmod 0664 "$profile"
expect_reject mode-only-control mode-bits-only-without-ACL "$profile"
chmod 0644 "$profile"
setfacl -m u:65534:rw,m::rw "$profile"
[[ $(stat -c %a "$profile") == 664 ]] || { echo 'effective writable ACL did not project to group mode bits' >&2; exit 1; }
expect_reject effective-writable-acl acl-and-group-mode-both-writable-under-posix-acl "$profile"
setfacl -b "$profile"
chmod 0644 "$profile"
chown 65534:0 "$profile"
expect_reject unexpected-uid ownership-uid-policy "$profile"
chown 0:0 "$profile"
chown 0:65534 "$profile"
expect_reject unexpected-gid ownership-gid-policy "$profile"
chown 0:0 "$profile"
ln "$profile" "$test_dir/hardlink.json"
expect_reject hardlink profile-link-count-policy "$profile"
rm "$test_dir/hardlink.json"
ln -s profile.json "$test_dir/symlink.json"
expect_reject leaf-symlink leaf-symlink-policy-or-selinux-check-avc "$test_dir/symlink.json"
mkdir "$test_dir/subdir"
cp "$profile" "$test_dir/subdir/profile.json"
ln -s subdir "$test_dir/alias"
expect_reject intermediate-symlink intermediate-symlink-policy-or-selinux-check-avc "$test_dir/alias/profile.json"
mkfifo "$test_dir/fifo.json"
expect_reject fifo special-file-policy-or-selinux-check-avc "$test_dir/fifo.json"
mkdir "$test_dir/mounted"
mount --bind "$test_dir" "$test_dir/mounted"
bound=true
expect_reject unexpected-bind mount-boundary-policy "$test_dir/mounted/profile.json"
umount "$test_dir/mounted"
bound=false
echo 'PASS: scripted cases. POSIX effective writable ACL necessarily projects write into the group mode mask; the ACL rejection is therefore not isolated operationally. Parser isolation is covered by Rust unit regressions. Correlate case timestamps with AVC records before assigning symlink/FIFO rejection cause.'
