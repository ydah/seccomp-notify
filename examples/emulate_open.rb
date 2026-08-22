# frozen_string_literal: true

require "seccomp/notify"

abort "usage: #{$PROGRAM_NAME} REPLACEMENT COMMAND [ARG...]" if ARGV.length < 2
replacement = File.expand_path(ARGV.shift)
policy = Seccomp::Notify::Policy.new { notify :openat }
supervisor = Seccomp::Notify.spawn(policy) { exec(*ARGV) }
supervisor.on(:openat) do |request|
  if request.read_string(request.args[1]) == "/dev/urandom"
    File.open(replacement) { |file| request.add_fd!(file) }
  else
    request.continue!(unsafe: true)
  end
end
exit(supervisor.run.exitstatus)
