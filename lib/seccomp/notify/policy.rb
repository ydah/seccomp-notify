# frozen_string_literal: true

module Seccomp
  module Notify
    class Policy
      DEFAULTS = {
        allow: Constants::SECCOMP_RET_ALLOW,
        errno: Constants::SECCOMP_RET_ERRNO | Errno::EPERM::Errno,
        kill: Constants::SECCOMP_RET_KILL_PROCESS
      }.freeze

      attr_reader :default_action

      def initialize(default: :allow, deny_io_uring: true, flags: 0, &block)
        @default_action = DEFAULTS.fetch(default) { raise InvalidPolicyError, "invalid default action: #{default.inspect}" }
        @flags = flags
        @notifications = []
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

      # Rejects syscalls in the kernel without notifying the supervisor.
      # @param names [Array<Symbol>]
      # @param errno [Class, Integer] an Errno class or numeric errno
      # @return [void]
      def deny(*names, errno: Errno::EPERM)
        number = errno.respond_to?(:const_get) ? errno::Errno : Integer(errno)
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
        notified.merge(denied)
      end

      def notified?(name)
        @notifications.include?(name.to_sym)
      end

      private

      def validate!
        raise InvalidPolicyError, "sendmsg cannot be notified because it carries the listener fd" if notified?(:sendmsg)
        if (@flags & Constants::SECCOMP_FILTER_FLAG_TSYNC).positive?
          raise InvalidPolicyError, "TSYNC and NEW_LISTENER cannot be combined"
        end
      end
    end
  end
end
