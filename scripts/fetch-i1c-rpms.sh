#!/usr/bin/env bash
# Fetch the exact RPMs pinned for the I1.C offline toolchain image.
#
# Downloads only missing files from the openSUSE Tumbleweed repo-oss tree,
# then verifies every file against selinux/i1c-offline/rpms.sha256 and
# toolchain-rpms.sha256 and checks openSUSE signatures (key 29b700a4).
# Downloaded RPMs land in selinux/i1c-offline/{rpms,toolchain-rpms}/ and are
# gitignored: the versioned manifests in git are the durable record.
# Re-running is idempotent. Nothing is installed on the host.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
base="$repo_root/selinux/i1c-offline"
mirror="https://download.opensuse.org/tumbleweed/repo/oss"

die() { printf 'fetch-i1c-rpms: %s\n' "$*" >&2; exit 1; }
command -v curl >/dev/null 2>&1 || die 'curl is required'
command -v sha256sum >/dev/null 2>&1 || die 'sha256sum is required'
command -v rpmkeys >/dev/null 2>&1 || die 'rpmkeys is required'

fetch_from_manifest() {
    local manifest=$1 dest_dir=$2
    [[ -f "$manifest" ]] || die "missing manifest: $manifest"
    mkdir -p "$dest_dir"
    local file sub url
    while read -r _hash file; do
        [[ -n "$file" ]] || continue
        case "$file" in
            *.noarch.rpm) sub=noarch ;;
            *) sub=x86_64 ;;
        esac
        if [[ -s "$dest_dir/$file" ]]; then
            continue
        fi
        url="$mirror/$sub/${file/+/%2B}"
        printf 'fetch %s\n' "$file"
        curl -sfL --retry 3 --max-time 300 -o "$dest_dir/$file.tmp" "$url" ||
            die "download failed: $url (rolling repo-oss drops superseded builds; copy the manifest-verified file from the laboratory pinned storage instead, see selinux/i1c-offline/PROVENANCE.md)"
        mv "$dest_dir/$file.tmp" "$dest_dir/$file"
    done < "$manifest"
    (cd "$dest_dir" && sha256sum -c "$manifest" --quiet) ||
        die "SHA-256 verification failed for $manifest"
    rpmkeys --checksig "$dest_dir"/*.rpm >/dev/null ||
        die "signature verification failed in $dest_dir"
    printf 'verified %s (%s files)\n' "$manifest" "$(wc -l < "$manifest")"
}

fetch_from_manifest "$base/rpms.sha256" "$base/rpms"
fetch_from_manifest "$base/toolchain-rpms.sha256" "$base/toolchain-rpms"
printf '%s\n' 'All pinned I1.C toolchain RPMs fetched and verified.'
