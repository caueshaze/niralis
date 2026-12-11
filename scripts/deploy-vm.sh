#!/usr/bin/env bash
# Build, package, transfer and install a Niralis release on a test VM.
set -euo pipefail

usage() {
    printf '%s\n' 'Usage: scripts/deploy-vm.sh --host HOST [--user USER] [--skip-tests] [--skip-format-check] [--skip-build] [--no-restart] [--trusted-profile]'
    printf '%s\n' '  --trusted-profile  Opt-in (default off): also bundle niralis-capability-owner, niralis-profile-supervisor and the linked I1.C candidate policy; remote install stages them without loading or enabling.'
}
die() { printf 'deploy-vm: %s\n' "$*" >&2; exit 1; }

host=''
remote_user='vm'
run_tests=true
run_format=true
run_build=true
restart=true
trusted_profile=false
while (($#)); do
    case "$1" in
        --host) (($# >= 2)) || die '--host needs a value'; host=$2; shift ;;
        --user) (($# >= 2)) || die '--user needs a value'; remote_user=$2; shift ;;
        --skip-tests) run_tests=false ;;
        --skip-format-check) run_format=false ;;
        --skip-build) run_build=false ;;
        --no-restart) restart=false ;;
        --trusted-profile) trusted_profile=true ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
    shift
done
[[ -n "$host" ]] || { usage >&2; die '--host is required'; }
command -v ssh >/dev/null || die 'ssh is required'
command -v scp >/dev/null || die 'scp is required'

"$run_format" && cargo fmt --all -- --check
"$run_tests" && cargo test --workspace
"$run_build" && cargo build --release --workspace
make -B -C selinux all
python3 scripts/check-selinux-package.py selinux/niralis.pp

for artifact in niralisd niralisctl niralis-session-worker niralis-session-child niralis-session-probe; do
    [[ -x "target/release/$artifact" ]] || die "missing artifact: target/release/$artifact"
done
candidate_policy=target/i1c-offline/artifact/candidate.policy
if "$trusted_profile"; then
    for artifact in niralis-capability-owner niralis-profile-supervisor; do
        [[ -x "target/release/$artifact" ]] || die "missing artifact: target/release/$artifact"
    done
    [[ -f "$candidate_policy" ]] || die "TrustedProfile bundling requires the linked candidate at $candidate_policy (see selinux/i1c-offline/README.md)"
    [[ -f selinux/i1c-offline/candidate.sha256 ]] || die 'missing versioned candidate hash'
    actual_candidate="$(sha256sum "$candidate_policy" | awk '{print $1}')"
    expected_candidate="$(cat selinux/i1c-offline/candidate.sha256)"
    [[ "$actual_candidate" == "$expected_candidate" ]] || die "candidate policy SHA-256 mismatch: got $actual_candidate, expected $expected_candidate"
fi

stage=$(mktemp -d "${TMPDIR:-/tmp}/niralis-release-stage.XXXXXX")
bundle=$(mktemp "${TMPDIR:-/tmp}/niralis-release.XXXXXX.tgz")
cleanup_local() { rm -rf "$stage"; rm -f "$bundle"; }
trap cleanup_local EXIT
mkdir -p "$stage/target/release" "$stage/systemd" "$stage/config/pam" "$stage/selinux" "$stage/scripts"
for artifact in niralisd niralisctl niralis-session-worker niralis-session-child niralis-session-probe; do
    cp "target/release/$artifact" "$stage/target/release/$artifact"
done
if "$trusted_profile"; then
    for artifact in niralis-capability-owner niralis-profile-supervisor; do
        cp "target/release/$artifact" "$stage/target/release/$artifact"
    done
    mkdir -p "$stage/selinux/i1c-offline" "$stage/target/i1c-offline/artifact"
    cp "$candidate_policy" "$stage/target/i1c-offline/artifact/candidate.policy"
    cp selinux/i1c-offline/candidate.sha256 "$stage/selinux/i1c-offline/candidate.sha256"
fi
cp systemd/niralisd.service "$stage/systemd/niralisd.service"
mkdir -p "$stage/systemd/tmpfiles.d"
cp systemd/tmpfiles.d/niralis.conf "$stage/systemd/tmpfiles.d/niralis.conf"
cp config/pam/niralis "$stage/config/pam/niralis"
cp selinux/niralis.pp "$stage/selinux/niralis.pp"
cp scripts/check-selinux-package.py "$stage/scripts/check-selinux-package.py"
cp selinux/manage_default_contexts.py "$stage/selinux/manage_default_contexts.py"
cp scripts/install-vm.sh "$stage/scripts/install-vm.sh"
cp scripts/installer-common.sh "$stage/scripts/installer-common.sh"
tar -C "$stage" -czf "$bundle" target systemd config selinux scripts

checksum=$(sha256sum "$bundle" | awk '{print $1}')
remote_bundle="/tmp/niralis-release-$(date +%Y%m%d%H%M%S)-$$.tgz"
target="$remote_user@$host"
printf 'Local bundle: %s\nSHA256: %s\n' "$bundle" "$checksum"
scp "$bundle" "$target:$remote_bundle"

read -r -d '' remote_script <<'EOF' || true
set -euo pipefail
bundle=$1; expected_sha=$2; restart=$3; trusted_profile=$4
[[ $(sha256sum "$bundle" | awk '{print $1}') == "$expected_sha" ]] || { echo 'bundle checksum mismatch' >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/niralis-deploy.XXXXXX")
cleanup() { rm -rf "$work"; rm -f "$bundle"; }
trap cleanup EXIT
tar -xzf "$bundle" -C "$work"
args=(--root "$work")
[[ "$restart" == true ]] || args+=(--no-restart)
[[ "$trusted_profile" == true ]] && args+=(--trusted-profile)
bash "$work/scripts/install-vm.sh" "${args[@]}"
EOF
printf -v quoted_script '%q' "$remote_script"
printf -v quoted_bundle '%q' "$remote_bundle"
printf -v quoted_checksum '%q' "$checksum"
printf -v quoted_restart '%q' "$restart"
printf -v quoted_trusted_profile '%q' "$trusted_profile"
ssh -tt "$target" "bash -c $quoted_script -- $quoted_bundle $quoted_checksum $quoted_restart $quoted_trusted_profile"
printf '%s\n' 'VM deployment completed.'
