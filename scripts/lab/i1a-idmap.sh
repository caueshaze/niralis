#!/usr/bin/env bash
# Separate, disposable guest mount namespace; do not execute on the host.
set -euo pipefail
probe=${1:-}
[[ $# -ge 2 && $2 == --ack-disposable-guest && $probe == /* && -x $probe ]] || {
    echo "usage: $0 /absolute/path/to/i1a_rootowned_probe --ack-disposable-guest" >&2; exit 2;
}
[[ $(id -u) == 0 && ${NIRALIS_I1A_DISPOSABLE_GUEST:-} == yes ]] || exit 2
systemd-detect-virt --vm --quiet || { echo 'not a detected VM; refusing' >&2; exit 2; }
for command in unshare mount umount python3 timeout restorecon; do command -v "$command" >/dev/null || exit 2; done
if [[ ${3:-} != --private-mount-namespace ]]; then
    exec unshare --mount --propagation private -- "$0" "$probe" "$2" --private-mount-namespace
fi
root=/etc/niralis/profiles
[[ -d $root && ! -L $root ]] || { echo 'profile root missing or symlink' >&2; exit 2; }
source_dir=$(mktemp -d /etc/niralis/i1a-idmap-source.XXXXXXXX)
desktop_dir=$(mktemp -d /etc/niralis/i1a-idmap-desktop.XXXXXXXX)
baseline_dir=$(mktemp -d "$root/i1a-idmap-baseline.XXXXXXXX")
mounted=false
cleanup() {
    if "$mounted" && ! umount "$root"; then
        echo "FAILED to unmount in private namespace; preserving $source_dir and $baseline_dir" >&2
        return 1
    fi
    rm -rf -- "$source_dir" "$desktop_dir" "$baseline_dir"
}
trap cleanup EXIT
chmod 0755 "$source_dir" "$desktop_dir" "$baseline_dir"
printf '[Desktop Entry]\nType=Application\nName=I1A idmap\nExec=/usr/bin/true\n' > "$desktop_dir/i1a.desktop"
printf '%s\n' '{"version":1,"id":"i1a-idmap","executable":"/usr/bin/true","argv":["/usr/bin/true"]}' > "$source_dir/profile.json"
cp "$source_dir/profile.json" "$baseline_dir/profile.json"
chmod 0644 "$desktop_dir/i1a.desktop" "$source_dir/profile.json" "$baseline_dir/profile.json"
restorecon -RF "$source_dir" "$desktop_dir" "$baseline_dir"
echo 'positive control before idmapped mount:'
timeout 15s "$probe" "$desktop_dir" "$baseline_dir/profile.json"
if ! mount --bind --map-users 0:0:1 --map-groups 0:0:1 "$source_dir" "$root"; then
    echo 'INCONCLUSIVE: kernel/util-linux cannot create this idmapped mount' >&2
    exit 77
fi
mounted=true
# Independently prove MOUNT_ATTR_IDMAP on the descriptor; unavailable is not a pass.
set +e
python3 - "$root" <<'PY'
import ctypes, os, sys
class Req(ctypes.Structure):
    _fields_ = [('size',ctypes.c_uint32),('fd',ctypes.c_uint32),('id',ctypes.c_uint64),('mask',ctypes.c_uint64)]
fd = os.open(sys.argv[1], os.O_PATH | os.O_CLOEXEC)
req = Req(ctypes.sizeof(Req),fd,0,2)
buf = (ctypes.c_uint64 * 512)()
libc = ctypes.CDLL(None,use_errno=True)
rc = libc.syscall(457,ctypes.byref(req),buf,ctypes.sizeof(buf),1)
print('statmount result=',rc,'errno=',ctypes.get_errno(),'mask=',hex(buf[1]),'mount_id=',buf[5],'attributes=',hex(buf[8]))
os.close(fd)
sys.exit(0 if rc == 0 and (buf[0] & 0xffffffff) >= 72 and buf[1] & 2 and buf[8] & 0x100000 else 77)
PY
inspection=$?
set -e
if [[ $inspection != 0 ]]; then echo 'INCONCLUSIVE: could not independently confirm idmap' >&2; exit 77; fi
stat -c '%n uid=%u gid=%g mode=%a links=%h' "$root" "$root/profile.json"
if [[ $(stat -c '%u:%g' "$root") != 0:0 || $(stat -c '%u:%g' "$root/profile.json") != 0:0 ]]; then
    echo 'INCONCLUSIVE: apparent UID/GID differ; rejection would not isolate idmap' >&2
    exit 77
fi
set +e
output=$(timeout 15s "$probe" "$desktop_dir" "$root/profile.json" 2>&1)
status=$?
set -e
printf 'idmap capture: status=%d output=%s\n' "$status" "$output"
[[ $status != 0 && $status != 124 && $status != 137 && $output == *SessionSelectionChanged* ]] || exit 1
echo 'PASS: independently observed idmapped mount rejected at an approved mount boundary'
