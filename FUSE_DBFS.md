# Experimental FUSE-backed DBFS worker sandbox

## Status

The optional `filesystem_backend: "fuse"` backend stages native filesystem
operations directly into the same `files` DBFS record format used by Python.
The guest does **not** get a writable host filesystem. The FUSE daemon runs
outside the guest, serving a mount bound to `/work` inside Bubblewrap.

Unlike the existing native-output collector, it processes individual write,
truncate, rename, unlink and mkdir operations as they happen. The journal is
kept in an anonymous Linux `memfd`, not a plaintext host file; only validated
DBFS operations are returned to the parent for normal commit/settlement.

This is an **experimental opt-in mode**. It has unit tests for DBFS/FUSE
operation semantics and failure when FUSE is unavailable, but has **not**
passed a live FUSE mount and guest execution test in this environment.

## Enable on a compatible Linux worker

Add this to that worker's `peer.json`:

```json
"filesystem_backend": "fuse"
```

Install a compatible Python `fuse`/fusepy binding for the worker's **host-side**
Python interpreter, together with `fusermount3`, a compatible libfuse, a
working `/dev/fuse`, Bubblewrap, libseccomp and Landlock kernel support.
Do not grant broad device or mount capabilities to guest code.

If any required FUSE prerequisite is missing, the worker reports an execution
error and rejects FUSE-mode jobs. There is **no automatic fallback** to the
legacy Python/native collector when FUSE was explicitly selected.

## Security boundary

- `/usr`, `/bin`, `/lib`, `/lib64`, the project and the virtualenv are
  read-only or are supplied as immutable memory inputs.
- `/work` is a DBFS-backed FUSE mount; `/tmp` is separate RAM-backed scratch.
- Landlock denies filesystem writes outside `/work`, `/tmp`, and the synthetic
  sandbox `/dev` tree. Seccomp prevents subprocess execution and Bubblewrap
  isolates host mounts and devices.
- Python-level `open`/`pathlib`/`os` interception remains for user scripts.
  C libraries that perform ordinary filesystem operations on `/work` reach FUSE.
- DBFS and FUSE writes to the same record during one job are rejected as a
  conflict rather than silently overwriting one result.

This does not intercept writes by the **host** or a privileged process outside
the sandbox. It does not promise safety against kernel vulnerabilities or a
malicious privileged FUSE daemon. Some APIs (such as uncommon FUSE ioctls and
kernel-specific file operations) are not yet supported. Temporary `/tmp` data
is not persisted in DBFS.

## Deployment checks

Before enabling this for paid or untrusted jobs, verify on the actual target
Linux/WSL machine: native C and Python extension writes, mmap/truncate/rename,
cross-directory operations, deletion, disk quota, FUSE unmount on timeout,
process crashes, worker restart and concurrent DBFS/native writes. Confirm
that a user process cannot open or change any protected host path or raw disk
device. Only promote from experimental after this test matrix passes.
