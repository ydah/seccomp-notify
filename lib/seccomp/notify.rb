# frozen_string_literal: true

require_relative "notify/version"
require_relative "notify/errors"

unless RUBY_PLATFORM.include?("linux")
  raise Seccomp::Notify::NotSupportedError, "seccomp-notify supports Linux only"
end

require "rbconfig"
require "socket"
require_relative "notify/constants"
require_relative "notify/structs"
require_relative "notify/libc"
require_relative "notify/ioctl"
require_relative "notify/syscalls"
require_relative "notify/bpf/instruction"
require_relative "notify/bpf/program"
require_relative "notify/bpf/builder"
require_relative "notify/policy"
require_relative "notify/filter"
require_relative "notify/fd_passing"
require_relative "notify/target_memory"
require_relative "notify/request"
require_relative "notify/features"
require_relative "notify/supervisor"

module Seccomp
  module Notify
    class << self
      def supported?
        Features.supported?
      end

      def features
        @features ||= Features.detect
      end

      def notif_sizes
        @notif_sizes ||= Libc.notif_sizes
      end

      def spawn(policy, recv_timeout: 10, **supervisor_options, &target)
        raise ArgumentError, "target block is required" unless target

        parent_socket, child_socket = UNIXSocket.pair
        pid = fork do
          parent_socket.close
          listener = Filter.install!(BPF::Builder.new(policy).build, flags: policy.flags)
          FdPassing.send_fd(child_socket, listener)
          child_socket.close
          listener.close
          target.call
          exit! 0
        rescue Exception => error # rubocop:disable Lint/RescueException
          warn("seccomp-notify target setup failed: #{error.message}")
          exit! 127
        end
        child_socket.close
        listener = FdPassing.recv_fd(parent_socket, timeout: recv_timeout)
        parent_socket.close
        Supervisor.new(listener, target_pid: pid, **supervisor_options)
      rescue StandardError
        parent_socket&.close unless parent_socket&.closed?
        child_socket&.close unless child_socket&.closed?
        Process.waitpid(pid) if pid
        raise
      end

      def supervise_self(policy, supervisor: :spawn, **options, &configure)
        parent_socket, supervisor_socket = UNIXSocket.pair
        target_pid = Process.pid
        supervisor_pid = case supervisor
        when :fork
          fork_supervisor(supervisor_socket, parent_socket, target_pid, options, configure)
        when :spawn
          raise ArgumentError, "supervisor: :spawn does not support Ruby handler blocks" if configure
          spawn_supervisor(supervisor_socket, parent_socket, target_pid, options)
        else
          raise ArgumentError, "supervisor must be :spawn or :fork"
        end

        supervisor_socket.close
        listener = Filter.install!(BPF::Builder.new(policy).build, flags: policy.flags)
        FdPassing.send_fd(parent_socket, listener)
        listener.close
        parent_socket.close
        Process.detach(supervisor_pid)
        supervisor_pid
      end

      private

      def fork_supervisor(socket, other_socket, target_pid, options, configure)
        fork do
          other_socket.close
          Process.setsid
          listener = FdPassing.recv_fd(socket)
          socket.close
          instance = Supervisor.new(listener, target_pid:, **options)
          configure ? configure.call(instance) : instance.on_unknown { |request| request.continue! }
          instance.run
          exit! 0
        rescue Exception => error # rubocop:disable Lint/RescueException
          warn("seccomp-notify supervisor failed: #{error.message}")
          exit! 1
        end
      end

      def spawn_supervisor(socket, other_socket, target_pid, options)
        other_socket.close_on_exec = true
        socket.close_on_exec = false
        encoded_options = Marshal.dump(options).unpack1("H*")
        Process.spawn(
          RbConfig.ruby,
          File.expand_path("../../exe/seccomp-notify-supervisor", __dir__),
          socket.fileno.to_s,
          target_pid.to_s,
          encoded_options,
          socket.fileno => socket.fileno,
          pgroup: true
        )
      end
    end
  end
end
