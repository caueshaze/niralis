# I1.C offline boundary experiment

This is not a deployable policy or a production proof. Run the offline linker
against the exact signed openSUSE targeted RPM 20261127-1.1. The default run
reports the base-policy conflict. `--experiment-base-exception` evaluates an
explicit, unapproved exception in temporary files only; it never installs policy.

The exception keeps the three transient types outside `domain`, exempts them
from two complement sets used by the base's process-type assertions, and keeps
all neverallow checks enabled. The added assertions reject fork/dyntransition
and ptrace, and reject outgoing Unix socket writes from the probe. The candidate
models a separate launcher owner and a dedicated anonymous confirmation pipe.
Pipe write is a byte channel, not an SCM_RIGHTS channel.

This does NOT implement the isolated launcher process, its bootstrap, complete
runtime permissions, fd inheritance sanitation, confirmation framing, scope
verification, or a disposal producer. In particular, a declared SELinux type does
not create exclusive ownership. Those remain required after the base exception
is reviewed. Do not consume the output as an operational authorization.
