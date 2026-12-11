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
openSUSE targeted base; see `i1c-offline/README.md` and
`i1c-offline/PROVENANCE.md` for the durable, digest-pinned reproduction
procedure. It is not installed or loaded by `make -C selinux`, by
`semodule -i niralis.pp`, or by the installers' default path. The installers'
opt-in `--trusted-profile` staging only copies the two extra binaries
(`niralis-capability-owner` → `niralis_i1c_owner_exec_t`,
`niralis-profile-supervisor` → `niralis_i1c_supervisor_exec_t`, per
`i1c-offline/runtime.fc` and `niralis_i1c_probe.fc`) and the candidate file
to `/usr/share/niralis/i1c/candidate.policy`, after SHA-256 verification.
Loading the candidate and enabling TrustedProfile remain separate,
explicitly authorized operator acts; both gates stay closed by default.

## Reversal

```sh
sudo python3 selinux/manage_default_contexts.py uninstall
sudo semodule -r niralis
sudo restorecon -Rv /usr/bin/niralisd /usr/sbin/niralisd /usr/libexec/niralis-session-worker /usr/libexec/niralis-session-child /usr/libexec/niralis-session-probe /var/lib/niralis
```
