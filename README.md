# seccomp-notify

Pure Ruby plumbing for Linux [`SECCOMP_RET_USER_NOTIF`](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html). It builds cBPF filters, transfers listener file descriptors, supervises notifications, reads target memory, and injects file descriptors without a native extension.

> [!WARNING]
> This gem is a mechanism, not a security policy or a complete sandbox. Never inspect a pointer argument and then use `continue!` as a security decision: another target thread can change that memory between inspection and syscall execution (TOCTOU). Reject the syscall or emulate it instead.

Seccomp cannot intercept vDSO calls, I/O submitted through an existing `io_uring`, operations on already-open file descriptors, or indirect shared-memory effects. `io_uring_setup` is denied by default. If the supervisor dies, blocked notification syscalls return `ENOSYS`.

`fcntl` and `sendmsg` must remain allowed because Ruby uses them to wrap and transfer the listener fd; policies that try to notify or deny them are rejected.

## Requirements

- Linux on x86_64 or aarch64
- Ruby 3.1 or newer
- Linux 5.0 or newer; ADDFD needs 5.9 or newer
- `CONFIG_SECCOMP_FILTER=y`

Container runtimes may block `seccomp(2)` with their own profile. For Docker development, use an isolated test container with:

```sh
docker run --rm --security-opt seccomp=unconfined -v "$PWD:/app" -w /app ruby:3.4 bundle exec rake
```

## Installation

```ruby
gem "seccomp-notify"
```

## Usage

The recommended shape keeps the unfiltered supervisor in the parent and installs the filter in a child:

```ruby
require "seccomp/notify"

open_syscalls = RUBY_PLATFORM.include?("x86_64") ? %i[open openat] : %i[openat]
policy = Seccomp::Notify::Policy.new do
  notify(*open_syscalls, :connect)
end

supervisor = Seccomp::Notify.spawn(policy) do
  exec("bundle", "install")
end

open_handler = proc do |request|
  path_argument = request.syscall == :open ? 0 : 1
  path = request.read_string(request.args[path_argument])
  if path == "/etc/shadow"
    request.error!(Errno::EACCES)
  else
    request.continue!(unsafe: true)
  end
end
open_syscalls.each { |syscall| supervisor.on(syscall, &open_handler) }

supervisor.on(:connect) { |request| request.error!(Errno::ENETUNREACH) }
status = supervisor.run
```

`request.pid` is an alias for `request.tid`: the kernel reports the thread ID that issued the syscall, not the process ID.

`supervise_self(policy, supervisor: :fork)` accepts a block that configures the child supervisor. The safer `:spawn` form starts a clean Ruby VM and therefore supports only the default pass-through handler. Both forms detach the supervisor child, so broad `Process.wait` calls in the target can still observe related lifecycle effects.

## Responses and features

- `allow!(value = 0)` emulates a successful return value without executing the syscall.
- `error!(Errno::EPERM)` returns an errno.
- `continue!` executes the original syscall when supported.
- `add_fd!(io)` injects a file descriptor when supported.
- `kill!` terminates the issuing task.

Use `Seccomp::Notify.features` to inspect runtime support. Set `SECCOMP_NOTIFY_DISABLE_FEATURES=addfd,continue` to force feature fallbacks in tests.

Targets started by this gem can call `Seccomp::Notify.supervisor_alive?` to poll the health pipe. If the target `exec`s, the pipe fd is inherited and published as `SECCOMP_NOTIFY_HEALTH_FD`.

## Development

Run `bundle exec rake`. Linux runs include real seccomp integration tests; other systems run only portable filter and layout tests. `spike/notify_min.c` is the reference C round trip, and `tools/gen_syscall_table.rb` regenerates architecture tables from Linux kernel headers.

Releases before 1.0 may change the API. The project is available under the MIT License.
