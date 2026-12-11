# I1.C toolchain image — provenance and pinned inputs (E-R)

This file consolidates every input needed to rebuild the offline linker
environment and reproduce the accepted candidate
`618e0d566a8d54a3feb6e809b91915aead340e1536ed70749cb27d4495ba9858`
(`candidate.sha256` in this directory). Nothing here is installed or loaded;
the linker only ever writes offline artifacts.

## Base image (by digest, never by floating tag)

| Item | Value |
|---|---|
| Reference | `registry.opensuse.org/opensuse/tumbleweed` |
| Manifest-list digest (use in `FROM`) | `sha256:3908dd41bba540c2c2ecc1bf4dedeba694ef5ed02097ff1708f2566ec8e40163` |
| amd64 manifest digest | `sha256:62ee7624f05427aeabef8c41fcdab7c49506c9d5529a58cd2a40ca6922db4e73` |
| Config digest / image ID | `sha256:1f7c0fe21001f7674948813c7b02946179d31dd05e71c0e1b765d644f26c89d3` |
| Image version label | `20261209.37.368` |

The preserved toolchain image built from this base in the laboratory storage
(`localhost/i1c-pinned-toolchain:20261127`) has manifest digest
`sha256:506f50dc00f302778f5eece871470892fbe59f77685d3bdcf96307f3fc7a78c4`.
It remains usable directly (offline path in `README.md`); the versioned
`Containerfile` rebuilds an equivalent image from local RPMs only. The E-R
rebuild (`localhost/i1c-pinned-toolchain:20261127-er1`, manifest digest
`sha256:379a185b58bbe8935595b96ca21daf672d0146e0293469a109daec6f3e93a58c`)
produces the identical 177-package set and reproduces the accepted
candidate; the digest differs because zypper transactions are replaced by
verified local `rpm -i` layers.

Known duplication, preserved intentionally: the base image ships
`libselinux1-3.12-1.1`, `libsemanage2-3.12-1.1` and `libsepol2-3.12-2.1`; the
pinned 3.11 builds below replace them with `--force`, exactly as in the
preserved image that reproduced the accepted candidate.

## SHA-256 manifests (the versioned record)

- `rpms.sha256` — 17 SELinux RPMs (3.11 toolchain + `selinux-policy` 20261127).
- `toolchain-rpms.sha256` — 37 build-tool RPMs formerly resolved by floating
  `zypper` (python313, gcc16, make, m4, cpio, findutils, pkg-config, glibc-devel
  and dependencies), now exact local files. No `zypper` layer remains.

RPM binaries are gitignored downloads; `scripts/fetch-i1c-rpms.sh` fetches
missing files from `https://download.opensuse.org/tumbleweed/repo/oss/`
(`x86_64/` or `noarch/`) and then verifies both manifests plus signatures.
Rolling-repo caveat: if openSUSE drops an exact build from repo-oss, the
fetch fails closed; fall back to the preserved image by digest above or to
laboratory copies verified against these manifests. Re-pinning to newer
RPMs is a new reviewed candidate, never a silent substitution.

Signing: all 54 RPMs verify with `rpmkeys --checksig` under openSUSE key
`35a2f86e29b700a4` (short `29b700a4`, RSA/SHA512; header/payload SHA-256 OK),
vendor `openSUSE`, packager `bugs.opensuse.org`. The linker additionally
rejects any `--rpm` whose SHA-256 is not
`42f559878f38ebd0d49a412d0c0ef005584041a79c4738a568d8dcaae3123902`
(`selinux-policy-targeted-20261127-1.1.noarch.rpm`, also in `rpms.sha256`)
and requires installed `selinux-policy-devel-20261127-1.1.noarch`.

## SELinux RPMs (17) — version and OBS provenance

DISTURL prefix for every row:
`obs://build.opensuse.org/openSUSE:Factory/standard/`

| RPM (NEVRA) | OBS revision / source |
|---|---|
| `checkpolicy-3.11-1.2.x86_64` | `240b577f2da98362d421658a43a19db7-checkpolicy` |
| `libselinux1-3.11-2.1.x86_64`, `selinux-tools-3.11-2.1.x86_64` | `d64d7a3d20da6f83fd1c67b031183e84-libselinux` |
| `python313-selinux-3.11-2.2.x86_64` | `d64d7a3d20da6f83fd1c67b031183e84-libselinux:libselinux-bindings` |
| `libsemanage2-3.11-1.2.x86_64` | `86a65cf3b845ecaec8ead30c893a8271-libsemanage` |
| `python313-semanage-3.11-1.3.x86_64` | `86a65cf3b845ecaec8ead30c893a8271-libsemanage:python-semanage` |
| `libsepol2-3.11-1.2.x86_64`, `libsepol-devel-3.11-1.2.x86_64` | `f6989ebfabb192f8fcc294486370a2cc-libsepol` |
| `policycoreutils-3.11-2.2.x86_64`, `policycoreutils-devel-3.11-2.2.x86_64`, `python313-policycoreutils-3.11-2.2.noarch` | `5b94a73890a6ba15db8ce00586c96a29-policycoreutils` |
| `python313-distro-1.9.0-4.6.noarch` | `8220f6c47340db42907f6401e3fe9477-python-distro` |
| `selinux-policy-20261127-1.1.noarch`, `selinux-policy-devel-20261127-1.1.noarch`, `selinux-policy-targeted-20261127-1.1.noarch` | `7fe7e5a6909ce99cb4a38a7d6fdd85bf-selinux-policy` |
| `python313-setools-4.7.1-1.1.x86_64`, `setools-console-4.7.1-1.1.x86_64` | `589a0a6903d49a631e4046924cb21921-setools` |

Note on counts: the E-R plan spoke of 18 RPMs; the verified inventory is 17
(the `RUN rpm -i` list, the laboratory build context and the preserved image
agree on 17). The plan figure is corrected here, not silently followed.

## Build-tool RPMs (37) — version and OBS provenance

Full file hashes are in `toolchain-rpms.sha256`. Source packages:

| Source RPM | RPMs |
|---|---|
| `gcc-16-1.2.src.rpm` | `gcc-16-1.2`, `cpp-16-1.2` |
| `gcc16-16.2.1+git9901-1.2.src.rpm` | `gcc16`, `cpp16`, `libasan8`, `libatomic1`, `libgomp1`, `libhwasan0`, `libitm1`, `liblsan0`, `libtsan2`, `libubsan1` (all `16.2.1+git9901-1.2.x86_64`) |
| `binutils-2.47-3.2.src.rpm` | `binutils`, `libctf0`, `libctf-nobfd0`, `libsframe3` |
| `glibc-2.44-5.1.src.rpm`, `linux-glibc-devel-7.3-1.1.src.rpm`, `libxcrypt-4.5.2-2.5.src.rpm` | `glibc-devel-2.44-5.1`, `linux-glibc-devel-7.3-1.1`, `libxcrypt-devel-4.5.2-2.5` |
| `python313-3.13.18-4.1.src.rpm`, `python313-core-3.13.18-4.2.src.rpm` | `python313-3.13.18-4.1`, `python313-base-3.13.18-4.2`, `libpython3_13-1_0-3.13.18-4.2` |
| `pkgconf-2.5.1-1.6.src.rpm` | `pkgconf`, `pkgconf-m4`, `pkgconf-pkg-config`, `libpkgconf7` |
| `make-4.4.1-3.8`, `m4-1.4.21-2.2`, `cpio-2.15-11.1`, `findutils-4.11.0-1.3` | same-named RPMs |
| `libalternatives-2.0+0.4f22c01-1.2`, `expat-2.11.0-1.1`, `isl-0.27-1.7`, `mpc-1.4.1-1.5`, `mpdecimal-4.0.1-2.6`, `mpfr-4.2.2-1.6` | `alts`, `libalternatives1`, `libexpat1`, `libisl23`, `libmpc3`, `libmpdec4`, `libmpfr6` |

OBS revisions (DISTURL suffixes, same prefix as above):
`alts`/`libalternatives1` `6acba16d44e177005c97ecb71a178f17-libalternatives`;
binutils group `dec9de494395238476641a489c7695a5-binutils`;
`cpio` `5d6889a91d4c21e6719074bb05ab350a-cpio`;
`gcc`/`cpp` `9376e3c479fd55bafcab98843d2f6318-gcc`;
gcc16 group `0275e4199ff0d5f2dca44c9bd0acb10b-gcc16`;
`findutils` `28bda7cc9a092c11a4cbdea1d6a3a771-findutils`;
`glibc-devel` `8afcca3751a9066b769b907ce575fe9f-glibc`;
`linux-glibc-devel` `0073bdef2b805f6dd7153d1d9e0efd5a-linux-glibc-devel`;
`libxcrypt-devel` `26dada4a1fdff5fd2c291d288073c1d9-libxcrypt`;
`m4` `8c2a859911987695b4b9e72464210f96-m4`;
`make` `01cdf4f730d18c0f48062a2e3e8128f6-make`;
pkgconf group `e0a1bcd8903da32752218a9ab380d688-pkgconf`;
python313 `7ef38a1f01532df30fc5e7efa9a08b53-python313`;
python313-base/libpython `7ef38a1f01532df30fc5e7efa9a08b53-python313:base`;
`libexpat1` `e4b3d3a8d292aa74cd947ca9f0d8e28b-expat`;
`libisl23` `6a158380ab84384d042e8d669ff31b62-isl`;
`libmpc3` `ab46781d9466c29f83403bc70d9bdd9f-mpc`;
`libmpdec4` `1f30e5212d20cf0570f748dea76790e9-mpdecimal`;
`libmpfr6` `b325b5bc3a9ef352f6fcbc1f75515730-mpfr`.

## Resulting environment fingerprint

Preserved image `rpm -qa` (123 base + 37 build tools + 17 SELinux = 177
packages, sorted `NAME-VERSION-RELEASE.ARCH` list) hashes to
`927309ca113e482f0f68b75ef2fa0079e3ce758e15a4dd010efc965273916d75`.
A rebuild from this directory must produce the same package set; record its
list digest beside the new image digest when re-validating the candidate.
