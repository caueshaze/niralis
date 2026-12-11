# I1.C offline runtime candidate

The linker performs no installation or loading. Link the exact signed openSUSE targeted
RPM 20261127-1.1 with `scripts/i1c_policy_link.py --rpm <local.rpm> --output <new-dir>
--classification-exception`. Unknown package/base hashes or devel versions are
refused. Revalidate every base update; generated `base_typeattr_*` names are not
an interface. The exception identifies two complement expressions, verifies
assertion-only usage and restricts membership to the three named transient types.
All base and candidate neverallow checks stay enabled.

The candidate consists of the existing Niralis module, `niralis_i1c_probe.te`,
`boundary.cil`, `runtime.cil`, and socket assertions derived from the pinned class
inventory. The linker records package/module/source hashes, command results,
durations, toolchain versions, required-grant queries and nine negative links.
It writes CIL and binary artifacts for offline reproduction. `candidate.sha256`
is the reviewed binary identity compiled into the runtime verifier; it is not
a declaration that the host or lab has this policy loaded. A new output does
not silently update that reference. `scripts/i1c_policy_verify.py` fails when
versioned sources, the linked artifact or `candidate.sha256` diverge; run it
after every relink and source change. `runtime.fc` is a candidate label file only.

The dedicated owner starts before capture, closes inherited FDs other than the
bootstrap pipes, drops capabilities, sets NNP/non-dumpability, checks its domain
and pins the effective policy/status page. It uses discovery's synchronous
RootOwned recapture, announces the measured digest, and waits for bound peer
authorization. A private listener accepts once; confirmation returns on an
anonymous write-only pipe. Neither endpoint nor executable is given to the
parent. The probe's existing user-bus audit runs in the transient bootstrap
supervisor domain, before the one-way entry into possession and before Ready.

The candidate arbiter adapter persists disposal-required before authorizing
send. Rollback excludes committed attempts via the existing cancellation lock,
kills/pins the exact probe using pidfd, reaps the owner, checks policy continuity,
and feeds the existing evaluator/witness/store. Policy changes or missing facts
retain authority. The effective verifier checks a complete policy hash, selinuxfs
identity, stable seqlock status, enforcing/deny_unknown and a bounded window.
No four-query approximation or caller-provided boolean authorizes disposal.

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

## Durable reproduction (E-R)

Everything below is versioned in this repository; no essential input lives
in `/tmp` or in undocumented host configuration. `PROVENANCE.md` records
image digests, all 54 RPM versions/OBS provenance/signing key, and the
resulting package fingerprint. The accepted candidate hash must remain
exactly `618e0d566a8d54a3feb6e809b91915aead340e1536ed70749cb27d4495ba9858`;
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
