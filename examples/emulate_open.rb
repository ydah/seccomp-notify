# frozen_string_literal: true

require "seccomp/notify"

abort "usage: #{$PROGRAM_NAME} REPLACEMENT COMMAND [ARG...]" if ARGV.length < 2
replacement = File.expand_path(ARGV.shift)
open_syscalls = RUBY_PLATFORM.include?("x86_64") ? %i[open openat] : %i[openat]
policy = Seccomp::Notify::Policy.new { notify(*open_syscalls) }
supervisor = Seccomp::Notify.spawn(policy) { exec(*ARGV) }
handler = proc do |request|
  path_argument = request.syscall == :open ? 0 : 1
  if request.read_string(request.args[path_argument]) == "/dev/urandom"
    File.open(replacement) { |file| request.add_fd!(file) }
  else
    request.continue!(unsafe: true)
  end
end
open_syscalls.each { |syscall| supervisor.on(syscall, &handler) }
exit(supervisor.run.exitstatus)
