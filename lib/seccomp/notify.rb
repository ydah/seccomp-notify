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

      # Detects optional kernel capabilities with isolated child probes.
      # @return [Hash<Symbol, Boolean>]
      def features
        @features ||= Features.detect
      end

      # Returns kernel-defined notification structure sizes.
      # @return [Hash<Symbol, Integer>]
      def notif_sizes
        @notif_sizes ||= Libc.notif_sizes
      end

      # Returns whether the supervisor-side health pipe is still open.
      #
      # @return [Boolean, nil] nil when the process was not started by this gem
      def supervisor_alive?
        reader = supervisor_health_reader
        reader ? IO.select([reader], nil, nil, 0).nil? : nil
      end

      # Starts a filtered child and returns its unfiltered parent supervisor.
      # @param policy [Policy]
      # @yield runs in the filtered child
      # @return [Supervisor]
      def spawn(policy, recv_timeout: 10, **supervisor_options, &target)
        raise ArgumentError, "target block is required" unless target
        unless recv_timeout.is_a?(Numeric) && recv_timeout.real? && recv_timeout.finite? && recv_timeout.positive?
          raise ArgumentError, "recv_timeout must be positive"
        end

        parent_socket, child_socket = UNIXSocket.pair
        program, install_flags = prepare_supervision(policy, supervisor_options, transfer_fd: child_socket.fileno)
        health_reader, health_writer = IO.pipe
        pid = fork do
          parent_socket.close
          health_writer.close
          keep_health_reader(health_reader)
          listener_fd = Filter.install!(program, flags: install_flags, raw: true)
          FdPassing.send_fd(child_socket, listener_fd)
          keep_transfer_socket(child_socket)
          listener = IO.for_fd(listener_fd, "r")
          listener.close
          target.call
          exit! 0
        rescue Exception => error # rubocop:disable Lint/RescueException
          warn("seccomp-notify target setup failed: #{error.message}")
          exit! 127
        end
        child_socket.close
        health_reader.close
        listener = FdPassing.recv_fd(parent_socket, timeout: recv_timeout)
        parent_socket.close
        Supervisor.new(listener, target_pid: pid, target_child: true, health_writer:, **supervisor_options)
      rescue StandardError
        listener&.close unless listener&.closed?
        parent_socket&.close unless parent_socket&.closed?
        child_socket&.close unless child_socket&.closed?
        health_reader&.close unless health_reader&.closed?
        health_writer&.close unless health_writer&.closed?
        terminate_child(pid)
        raise
      end

      # Installs a filter in the caller and starts a detached supervisor child.
      # @param policy [Policy]
      # @param supervisor [Symbol] :spawn or :fork
      # @return [Integer] supervisor process id
      def supervise_self(policy, supervisor: :spawn, **options, &configure)
        raise ArgumentError, "supervisor must be :spawn or :fork" unless %i[spawn fork].include?(supervisor)
        raise ArgumentError, "supervisor: :spawn does not support Ruby handler blocks" if supervisor == :spawn && configure

        selected_features = options.fetch(:features, features)
        raise NotSupportedError, "supervise_self requires CONTINUE when no handler block is given" if !configure && !selected_features[:continue]

        parent_socket, supervisor_socket = UNIXSocket.pair
        program, install_flags = prepare_supervision(policy, options, transfer_fd: parent_socket.fileno)
        health_reader, health_writer = IO.pipe
        target_pid = Process.pid
        supervisor_pid = case supervisor
        when :fork
          fork_supervisor(supervisor_socket, parent_socket, health_reader, health_writer, target_pid, options, configure)
        when :spawn
          spawn_supervisor(supervisor_socket, parent_socket, health_writer, target_pid, options)
        end

        supervisor_socket.close
        health_writer.close
        keep_health_reader(health_reader)
        listener_fd = Filter.install!(program, flags: install_flags, raw: true)
        FdPassing.send_fd(parent_socket, listener_fd)
        keep_transfer_socket(parent_socket)
        listener = IO.for_fd(listener_fd, "r")
        listener.close
        Process.detach(supervisor_pid)
        supervisor_pid
      rescue StandardError
        listener&.close unless listener&.closed?
        parent_socket&.close unless parent_socket&.closed?
        supervisor_socket&.close unless supervisor_socket&.closed?
        health_reader&.close unless health_reader&.closed?
        health_writer&.close unless health_writer&.closed?
        clear_health_reader(health_reader)
        terminate_child(supervisor_pid)
        raise
      end

      private

      def fork_supervisor(socket, other_socket, health_reader, health_writer, target_pid, options, configure)
        fork do
          other_socket.close
          health_reader.close
          Process.setsid
          listener = FdPassing.recv_fd(socket)
          socket.close
          instance = Supervisor.new(listener, target_pid:, target_child: false, health_writer:, **options)
          configure ? configure.call(instance) : instance.on_unknown { |request| request.continue! }
          instance.run
          exit! 0
        rescue Exception => error # rubocop:disable Lint/RescueException
          warn("seccomp-notify supervisor failed: #{error.message}")
          exit! 1
        end
      end

      def spawn_supervisor(socket, other_socket, health_writer, target_pid, options)
        other_socket.close_on_exec = true
        socket.close_on_exec = false
        health_writer.close_on_exec = false
        encoded_options = Marshal.dump(options).unpack1("H*")
        Process.spawn(
          RbConfig.ruby,
          "-I",
          File.expand_path("..", __dir__),
          File.expand_path("../../exe/seccomp-notify-supervisor", __dir__),
          socket.fileno.to_s,
          target_pid.to_s,
          encoded_options,
          health_writer.fileno.to_s,
          socket.fileno => socket.fileno,
          health_writer.fileno => health_writer.fileno,
          pgroup: true
        )
      end

      def prepare_supervision(policy, options, transfer_fd: nil)
        Supervisor.validate_options!(options)
        sizes = notif_sizes
        raise NotSupportedError, "unsupported kernel notification sizes: #{sizes.inspect}" unless sizes == Supervisor::EXPECTED_SIZES

        selected_features = options.fetch(:features, features)
        optional_flags = selected_features[:wait_killable_recv] ? Constants::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV : 0
        [BPF::Builder.new(policy, transfer_fd:).build, policy.flags | optional_flags]
      end

      def keep_health_reader(reader)
        reader.close_on_exec = false
        ENV["SECCOMP_NOTIFY_HEALTH_FD"] = reader.fileno.to_s
        @supervisor_health_reader = reader
      end

      def keep_transfer_socket(socket)
        socket.close_on_exec = false
        @listener_transfer_socket = socket
      end

      def supervisor_health_reader
        return @supervisor_health_reader if defined?(@supervisor_health_reader)

        fd = ENV["SECCOMP_NOTIFY_HEALTH_FD"]
        @supervisor_health_reader = IO.for_fd(Integer(fd), autoclose: false) if fd
      end

      def clear_health_reader(reader)
        return unless defined?(@supervisor_health_reader) && @supervisor_health_reader.equal?(reader)

        @supervisor_health_reader = nil
        ENV.delete("SECCOMP_NOTIFY_HEALTH_FD")
      end

      def terminate_child(pid)
        return unless pid

        waited = Process.waitpid(pid, Process::WNOHANG)
        return if waited

        Process.kill("KILL", pid)
        Process.waitpid(pid)
      rescue Errno::ECHILD, Errno::ESRCH
        nil
      end
    end
  end
end
