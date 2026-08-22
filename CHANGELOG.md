# Changelog

All notable changes to seccomp-notify are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).

## v0.2.0 - 2026-08-22

- Add argument-bit conditional notifications.
- Allow policies to supervise `sendmsg` while preserving listener transfer.
- Prevent notification receive from blocking the Ruby VM after target exit.

## v0.1.0 - 2026-08-22

- Initial release
