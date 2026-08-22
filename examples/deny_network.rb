# frozen_string_literal: true

require "seccomp/notify"

abort "usage: #{$PROGRAM_NAME} COMMAND [ARG...]" if ARGV.empty?

policy = Seccomp::Notify::Policy.new { notify :connect, :sendto }
supervisor = Seccomp::Notify.spawn(policy) { exec(*ARGV) }
supervisor.on(:connect) { |request| request.error!(Errno::ENETUNREACH) }
supervisor.on(:sendto) { |request| request.error!(Errno::ENETUNREACH) }
exit(supervisor.run.exitstatus)
