# Adversarial run orchestration

The parent adversarial_runner module delegates contract fixtures to contract.rs and optional command execution to execution.rs.

### Contracts and limits

On Unix, `run_live_command` invokes `sh -c` with an explicitly selected command
in its own process group. It concurrently drains both pipes, retains at most
64 KiB per stream and marks truncation. One original deadline covers execution
and pipe completion. Cleanup polls for at most 250 ms and does not follow a
descendant past that bound.

On Linux the shell's parent is a dedicated subreaper outside the owned group.
It sees the shell's exit with `WNOWAIT` and reaps it only after the one group
signal, so the zombie leader keeps the group ID allocated. On Linux 6.9 and
later that signal goes through the shell's pidfd
(`PIDFD_SIGNAL_PROCESS_GROUP`); earlier kernels, or kernels without pidfds,
use `kill(-pgid)`, and only while the shell is still unreaped. After that
signal, orphans are adopted by the subreaper and stopped only when a pidfd
still names that same direct child (parent and start time). A process that is
not a descendant is not signalled. Before the shell starts, the subreaper,
which never execs, closes every inherited descriptor above stdio except its
command memfd and its two pipe ends, with `close_range`, or from the
`/proc/self/fd` list on Linux before 5.9. If neither works, the command does
not start. SIGTERM, the subreaper's parent-death signal, starts cleanup. The
shell gets SIGPIPE back at its default action before exec. Other Unix
platforms signal only the owned group. The unreaped leader reserves the group
identity through that group signal. Darwin's zombie-only group `EPERM` is
accepted only after an owned exit observation and a bounded group-membership
check. Live members or failed checks remain errors. Ordinary exit codes are
preserved. Non-Unix live execution refuses until an equivalent owned-process
implementation exists.

This is not an untrusted-input sandbox. The Linux subreaper stops descendants
that leave the group, inside the cleanup bound; it does not confine every
other subprocess the operator might start. The selected-profile command and
aggregate matrix lifetime still need their own output and execution bounds.

### Entry points and maintenance

Use contract fixtures for schema checks. Any live command requires a separately reviewed operation and real controlled resources; avoid putting credentials in command strings or retained output.

### Local map

- [contract.rs](contract.rs)
- [execution.rs](execution.rs)

See the [parent guide](../README.md) for the enclosing component and runtime scope.
