# frozen_string_literal: true

require "open3"
require "rbconfig"

if RUBY_PLATFORM.include?("linux")
  require "seccomp/notify"
else
  require_relative "../lib/seccomp/notify/version"
  require_relative "../lib/seccomp/notify/errors"
  require_relative "../lib/seccomp/notify/constants"
  require_relative "../lib/seccomp/notify/structs"
  require_relative "../lib/seccomp/notify/ioctl"
  module Seccomp
    module Notify
      module Libc
        module_function

        def architecture = :x86_64
      end
    end
  end
  require_relative "../lib/seccomp/notify/syscalls"
  require_relative "../lib/seccomp/notify/bpf/instruction"
  require_relative "../lib/seccomp/notify/bpf/program"
  require_relative "../lib/seccomp/notify/bpf/builder"
  require_relative "../lib/seccomp/notify/policy"
  require_relative "../lib/seccomp/notify/fd_passing"
  require_relative "../lib/seccomp/notify/target_memory"
  require_relative "../lib/seccomp/notify/request"
  require_relative "../lib/seccomp/notify/features"
  require_relative "../lib/seccomp/notify/supervisor"
end

RSpec.configure do |config|
  config.before(:each, linux: true) do
    skip "Linux only" unless RUBY_PLATFORM.include?("linux")
  end
  # Enable flags like --only-failures and --next-failure
  config.example_status_persistence_file_path = ".rspec_status"

  # Disable RSpec exposing methods globally on `Module` and `main`
  config.disable_monkey_patching!

  config.expect_with :rspec do |c|
    c.syntax = :expect
  end
end
