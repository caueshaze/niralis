# Niralis SELinux policy

`niralis_t` is a dedicated display-manager domain. The privileged daemon,
worker, session child, and post-exec session probe use `niralis_exec_t` before
the probe applies PAM's pending final user context and execs the compositor.
The systemd `setpriv` wrapper starts in `unconfined_service_t`, but its exec of
the dedicated Niralis entrypoint transitions immediately into `niralis_t`.

## openSUSE prerequisites

```sh
sudo zypper install selinux-policy-devel policycoreutils-devel checkpolicy
```

## Build and install

```sh
make -C selinux
sudo semodule -i selinux/niralis.pp
sudo python3 selinux/manage_default_contexts.py install
sudo install -d -o root -g root -m 0700 /var/lib/niralis/recovery
sudo restorecon -Rv /usr/bin/niralisd /usr/sbin/niralisd /usr/libexec/niralis-session-worker /usr/libexec/niralis-session-child /usr/libexec/niralis-session-probe /etc/niralis /run/niralis /var/lib/niralis
sudo systemctl restart niralisd
```

The managed `default_contexts` row is required for `pam_selinux` to calculate
the final account context from `system_r:niralis_t:s0`. The installer changes
only that exact row and refuses a conflicting manual row.

The RootOwned profile reader uses `fstatfs` on pinned file descriptors to
reject unsupported filesystem types. The policy grants only
`niralis_t -> fs_t:filesystem getattr`; it does not grant filesystem reads,
mount operations, or `getattr` on other filesystem types. The lab capture
script enters the full `system_u:system_r:niralis_t:s0` context and refuses to
run that case unless SELinux reports Enforcing. Its probe must already carry
the `niralis_exec_t` entrypoint label, as the installed Niralis binaries do.

## I1.C offline candidate (not part of `niralis.pp`)

The TrustedProfile runtime candidate (`candidate.policy`, SHA-256 pinned in
`i1c-offline/candidate.sha256`) is linked offline against the reviewed
openSUSE targeted base. It is not installed or loaded by `make -C selinux`,
by `semodule -i niralis.pp`, or by the installers' default path. The
installers' opt-in `--trusted-profile` staging only copies the two extra
binaries (`niralis-capability-owner` → `niralis_i1c_owner_exec_t`,
`niralis-profile-supervisor` → `niralis_i1c_supervisor_exec_t`, per
`i1c-offline/runtime.fc` and `niralis_i1c_probe.fc`) and the candidate file
to `/usr/share/niralis/i1c/candidate.policy`, after SHA-256 verification.
Loading the candidate and enabling TrustedProfile remain separate,
explicitly authorized operator acts; both gates stay closed by default.
This section is the merged record formerly split between
`i1c-offline/README.md` and `i1c-offline/PROVENANCE.md`.

### The candidate and its runtime contract

The linker performs no installation or loading. Link the exact signed
openSUSE targeted RPM 20261127-1.1 with
`scripts/i1c_policy_link.py --rpm <local.rpm> --output <new-dir>
--classification-exception`. Unknown package/base hashes or devel versions
are refused. Revalidate every base update; generated `base_typeattr_*`
names are not an interface. The exception identifies two complement
expressions, verifies assertion-only usage and restricts membership to the
three named transient types. All base and candidate neverallow checks stay
enabled.

The candidate consists of the existing Niralis module,
`niralis_i1c_probe.te`, `boundary.cil`, `runtime.cil`, and socket assertions
derived from the pinned class inventory. The linker records
package/module/source hashes, command results, durations, toolchain
versions, required-grant queries and nine negative links. It writes CIL and
binary artifacts for offline reproduction. `candidate.sha256` is the
reviewed binary identity compiled into the runtime verifier; it is not a
declaration that the host or lab has this policy loaded. A new output does
not silently update that reference. `scripts/i1c_policy_verify.py` fails
when versioned sources, the linked artifact or `candidate.sha256` diverge;
run it after every relink and source change. `runtime.fc` is a candidate
label file only.

The dedicated owner starts before capture, closes inherited FDs other than
the bootstrap pipes, drops capabilities, sets NNP/non-dumpability, checks
its domain and pins the effective policy/status page. It uses discovery's
synchronous RootOwned recapture, announces the measured digest, and waits
for bound peer authorization. A private listener accepts once; confirmation
returns on an anonymous write-only pipe. Neither endpoint nor executable is
given to the parent. The probe's existing user-bus audit runs in the
transient bootstrap supervisor domain, before the one-way entry into
possession and before Ready.

The candidate arbiter adapter persists disposal-required before authorizing
send. Rollback excludes committed attempts via the existing cancellation
lock, kills/pins the exact probe using pidfd, reaps the owner, checks policy
continuity, and feeds the existing evaluator/witness/store. Policy changes
or missing facts retain authority. The effective verifier checks a complete
policy hash, selinuxfs identity, stable seqlock status, enforcing/
deny_unknown and a bounded window. No four-query approximation or
caller-provided boolean authorizes disposal.

The kernel readback at `/sys/fs/selinux/policy` is a re-serialization of the
loaded policydb, not the linked file bytes: entry order follows kernel
hashtab iteration and boolean slots carry current values, so byte-equality
with the linked artifact is unattainable in general (observed 2026-12-10:
same length and header, identical rule sets, permuted bytes). The verifier
therefore binds the installed file at
`/etc/selinux/targeted/policy/policy.<version>` (the file `load_policy`
loads) by its reviewed SHA-256 and requires the kernel image header
(version/config/symbol and ocontext counts) to match that file exactly;
status sequence continuity pins the window. The linker compiles with
`SEPOL_DENY_UNKNOWN` so the kernel reports deny_unknown=1.

The adapter is wired into the profile dispatcher under explicit operator
opt-in only: dispatch selects TrustedProfile solely when
`[profile_supervisor] enabled = true` is configured and the profile is
registered; otherwise sessions run traditionally. The config default is
disabled, the installers never write `enabled = true`, and their opt-in
`--trusted-profile` staging copies files without loading this candidate.
I1.C was accepted for the demonstrated scope on 2026-12-11 (operational
demonstration in the isolated lab VM under Enforcing, with recorded
limitations: one-shot profile supervisor per daemon lifetime and a retained
logout under investigation, each tracked as its own activity). The process
harness with real pipes, SCM_RIGHTS, fs-verity and process death remains
the regression suite for durable SeatRegistry cleanup and negative
retention; it does not replace operational validation. The existing
evaluator and recovery remain the only consumers; no second seat arbiter
exists. The base exception is not a permanent distribution requirement.

### Durable reproduction (E-R)

Everything below is versioned in this repository; no essential input lives
in `/tmp` or in undocumented host configuration. The provenance subsection
below records image digests, all 54 RPM versions/OBS provenance/signing
key, and the resulting package fingerprint. The accepted candidate hash
must remain exactly
`618e0d566a8d54a3feb6e809b91915aead340e1536ed70749cb27d4495ba9858`;
reproducing it must never silently become a new policy.

```sh
# 1. Fetch and verify the pinned RPMs (downloads only missing files):
./scripts/fetch-i1c-rpms.sh

# 2. Build the toolchain image from local files only (no zypper, no network
#    beyond the digest-pinned base pull):
podman build -f selinux/i1c-offline/Containerfile \
  -t localhost/i1c-pinned-toolchain:20261127-er1 selinux/i1c-offline

# 3. Link the candidate from a clean clone (read-only mount), writing the
#    artifact outside the clone:
mkdir -p target/i1c-offline-out
podman run --rm --network none --security-opt label=disable \
  -v "$PWD":/repo:ro \
  -v "$PWD/selinux/i1c-offline/rpms":/rpms:ro \
  -v "$PWD/target/i1c-offline-out":/out:rw \
  localhost/i1c-pinned-toolchain:20261127-er1 \
  python3 /repo/scripts/i1c_policy_link.py \
    --rpm /rpms/selinux-policy-targeted-20261127-1.1.noarch.rpm \
    --output /out/artifact --classification-exception

# 4. Verify: hash must equal candidate.sha256, and the cross-check must pass:
cat target/i1c-offline-out/artifact/candidate.sha256
python3 scripts/i1c_policy_verify.py \
  --artifact-dir target/i1c-offline-out/artifact --require-artifact
```

The preserved laboratory image
(`localhost/i1c-pinned-toolchain:20261127`, manifest digest
`sha256:506f50dc00f302778f5eece871470892fbe59f77685d3bdcf96307f3fc7a78c4`)
may be used at step 3 instead of rebuilding; both paths reproduce the same
candidate. The linker's `TemporaryDirectory` scratch is transient working
space only — inputs are the versioned sources plus `--rpm`, outputs are the
`--output` directory. Artifact transfer to a VM/host stays a separate,
explicitly authorized step (`load_policy` under root authority); this
procedure never loads anything.

### Provenance and pinned inputs (E-R)

This consolidates every input needed to rebuild the offline linker
environment and reproduce the accepted candidate
`618e0d566a8d54a3feb6e809b91915aead340e1536ed70749cb27d4495ba9858`
(`candidate.sha256` in `i1c-offline/`). Nothing here is installed or
loaded; the linker only ever writes offline artifacts.

#### Base image (by digest, never by floating tag)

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
It remains usable directly (offline path in the reproduction subsection
above); the versioned `Containerfile` rebuilds an equivalent image from
local RPMs only. The E-R rebuild
(`localhost/i1c-pinned-toolchain:20261127-er1`, manifest digest
`sha256:379a185b58bbe8935595b96ca21daf672d0146e0293469a109daec6f3e93a58c`)
produces the identical 177-package set and reproduces the accepted
candidate; the digest differs because zypper transactions are replaced by
verified local `rpm -i` layers.

Known duplication, preserved intentionally: the base image ships
`libselinux1-3.12-1.1`, `libsemanage2-3.12-1.1` and `libsepol2-3.12-2.1`; the
pinned 3.11 builds below replace them with `--force`, exactly as in the
preserved image that reproduced the accepted candidate.

#### SHA-256 manifests (the versioned record)

- `i1c-offline/rpms.sha256` — 17 SELinux RPMs (3.11 toolchain +
  `selinux-policy` 20261127).
- `i1c-offline/toolchain-rpms.sha256` — 37 build-tool RPMs formerly resolved
  by floating `zypper` (python313, gcc16, make, m4, cpio, findutils,
  pkg-config, glibc-devel and dependencies), now exact local files. No
  `zypper` layer remains.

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

#### SELinux RPMs (17) — version and OBS provenance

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

#### Build-tool RPMs (37) — version and OBS provenance

Full file hashes are in `i1c-offline/toolchain-rpms.sha256`. Source packages:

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

#### Resulting environment fingerprint

Preserved image `rpm -qa` (123 base + 37 build tools + 17 SELinux = 177
packages, sorted `NAME-VERSION-RELEASE.ARCH` list) hashes to
`927309ca113e482f0f68b75ef2fa0079e3ce758e15a4dd010efc965273916d75`.
A rebuild from this directory must produce the same package set; record its
list digest beside the new image digest when re-validating the candidate.

## Reversal

```sh
sudo python3 selinux/manage_default_contexts.py uninstall
sudo semodule -r niralis
sudo restorecon -Rv /usr/bin/niralisd /usr/sbin/niralisd /usr/libexec/niralis-session-worker /usr/libexec/niralis-session-child /usr/libexec/niralis-session-probe /var/lib/niralis
```
