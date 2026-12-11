# I1.C offline runtime candidate

No installation or loading is performed. Link the exact signed openSUSE targeted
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

Operational launch gates remain closed. The new adapter is not wired into the
default profile dispatcher. The process integration harness uses real pipes,
SCM_RIGHTS, fs-verity and process death, with an explicitly synthetic SELinux
page and local-user capture fixture. It tests durable SeatRegistry cleanup and
negative retention, not live SELinux enforcement, RootOwned deployment, PAM
transition or a successful operational compositor launch. These require separate
validation; this candidate does not close I1.C or make the base exception a
permanent distribution requirement. The existing evaluator and recovery remain
the only consumers; no second seat arbiter exists.
