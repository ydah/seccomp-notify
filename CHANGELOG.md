# Changelog

All notable changes to seccomp-notify are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).

## v0.2.0 - 2026-08-22

- Stop supervising a non-child target once it becomes a zombie.
- Read target memory from the current address space after `exec` and normalize EOF failures.

## v0.1.0 - 2026-08-22

- Initial release
