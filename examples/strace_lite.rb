# frozen_string_literal: true

require "seccomp/notify"

abort "usage: #{$PROGRAM_NAME} COMMAND [ARG...]" if ARGV.empty?

policy = Seccomp::Notify::Policy.new { notify :openat, :connect, :execve }
supervisor = Seccomp::Notify.spawn(policy) { exec(*ARGV) }
supervisor.on_unknown do |request|
  warn "#{request.tid} #{request.syscall}(#{request.args.map { |arg| "0x#{arg.to_s(16)}" }.join(", ")})"
  request.continue!
end
exit(supervisor.run.exitstatus)
