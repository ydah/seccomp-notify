# frozen_string_literal: true

module Seccomp
  module Notify
    class Policy
      BOOTSTRAP_SYSCALLS = %i[fcntl].freeze
      ALLOWED_FLAGS = Constants::SECCOMP_FILTER_FLAG_LOG |
        Constants::SECCOMP_FILTER_FLAG_SPEC_ALLOW |
        Constants::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
      DEFAULTS = {
        allow: Constants::SECCOMP_RET_ALLOW,
        errno: Constants::SECCOMP_RET_ERRNO | Errno::EPERM::Errno,
        kill: Constants::SECCOMP_RET_KILL_PROCESS
      }.freeze

      attr_reader :default_action

      def initialize(default: :allow, deny_io_uring: true, flags: 0, &block)
        @default_action = DEFAULTS.fetch(default) { raise InvalidPolicyError, "invalid default action: #{default.inspect}" }
        raise ArgumentError, "flags must be an integer" unless flags.is_a?(Integer)

        @flags = flags
        @notifications = []
        @conditional_notifications = []
        @denials = {}
        deny_io_uring! if deny_io_uring
        instance_eval(&block) if block
        validate!
      end

      # Marks syscalls for supervisor notification.
      # @param names [Array<Symbol>]
      # @return [void]
      def notify(*names)
        @notifications.concat(names.map(&:to_sym))
      end

      # Notifies only when one of the low 32 bits in a syscall argument is set.
      def notify_if(name, argument:, mask:)
        raise ArgumentError, "argument must be between 0 and 5" unless (0..5).cover?(argument)
        raise ArgumentError, "mask must be between 1 and 0xffffffff" unless mask.is_a?(Integer) && (1..0xffff_ffff).cover?(mask)

        @conditional_notifications << [name.to_sym, argument, mask]
      end

      # Rejects syscalls in the kernel without notifying the supervisor.
      # @param names [Array<Symbol>]
      # @param errno [Class, Integer] an Errno class or numeric errno
      # @return [void]
      def deny(*names, errno: Errno::EPERM)
        number = Constants.errno_number(errno)
        names.each { |name| @denials[name.to_sym] = number }
      end

      # Denies io_uring setup so submitted I/O cannot bypass seccomp.
      #
      # @return [void]
      def deny_io_uring!
        deny(:io_uring_setup, errno: Errno::ENOSYS)
      end

      def flags
        @flags
      end

      def decisions(arch)
        validate!
        notified = @notifications.to_h { |name| [Syscalls.number(name, arch), Constants::SECCOMP_RET_USER_NOTIF] }
        denied = @denials.to_h { |name, errno| [Syscalls.number(name, arch), Constants::SECCOMP_RET_ERRNO | errno] }
        notified.merge(denied).tap do |decisions|
          BOOTSTRAP_SYSCALLS.each do |name|
            decisions[Syscalls.number(name, arch)] = Constants::SECCOMP_RET_ALLOW unless @default_action == Constants::SECCOMP_RET_ALLOW
          end
        end
      end

      def notified?(name)
        @notifications.include?(name.to_sym)
      end

      def conditional_notifications(arch)
        @conditional_notifications.filter_map do |name, argument, mask|
          [Syscalls.number(name, arch), argument, mask] unless notified?(name) || @denials.key?(name)
        end
      end

      private

      def validate!
        conflict = (@notifications + @conditional_notifications.map(&:first)).find { |name| @denials.key?(name) }
        raise InvalidPolicyError, "#{conflict} cannot be both notified and denied" if conflict

        invalid_bootstrap = BOOTSTRAP_SYSCALLS.find { |name| notified?(name) || @denials.key?(name) }
        if invalid_bootstrap
          raise InvalidPolicyError, "#{invalid_bootstrap} must be allowed while transferring the listener fd"
        end
        raise InvalidPolicyError, "TSYNC and NEW_LISTENER cannot be combined" if (@flags & Constants::SECCOMP_FILTER_FLAG_TSYNC).positive?
        raise InvalidPolicyError, "unsupported filter flags: 0x#{@flags.to_s(16)}" unless (@flags & ~ALLOWED_FLAGS).zero?
      end
    end
  end
end
