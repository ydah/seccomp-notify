# frozen_string_literal: true

require "seccomp/notify"

policy = Seccomp::Notify::Policy.new { notify :connect, :openat }
$stdout.binmode
$stdout.write(Seccomp::Notify::BPF::Builder.new(policy).build.to_binary)
