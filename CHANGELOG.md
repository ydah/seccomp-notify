# Changelog

All notable changes to seccomp-notify are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).

## v0.3.0 - 2026-08-24

- Kill the issuing thread group without treating a thread ID as a process ID.
- Keep the listener transfer descriptor reserved so later `sendmsg` calls cannot bypass policy.
- Reject x32 syscalls, conflicting policy actions, and invalid emulated return values.
- Preserve the protocol-neutral type of decoded socket addresses.
- Marshal ioctl and seccomp buffers through native memory for compacting-GC safety.
- Reduce runtime feature detection from four isolated child probes to two and synchronize supervisor shutdown state.

## v0.2.0 - 2026-08-22

- Stop supervising a non-child target once it becomes a zombie.
- Read target memory from the current address space after `exec` and normalize EOF failures.

## v0.1.0 - 2026-08-22

- Initial release
