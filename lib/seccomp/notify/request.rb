# frozen_string_literal: true

module Seccomp
  module Notify
    class Request
      attr_reader :id, :tid, :flags, :nr, :instruction_pointer, :args
      alias_method :pid, :tid

      def self.from_binary(binary, listener:, sizes:, memory_cache:, features:)
        id, tid, flags, nr, audit_arch, ip, *args = binary.unpack(Structs::NOTIF_FORMAT)
        arch = case audit_arch
        when Constants::AUDIT_ARCH_X86_64 then :x86_64
        when Constants::AUDIT_ARCH_AARCH64 then :aarch64
        else raise NotSupportedError, "unsupported audit architecture 0x#{audit_arch.to_s(16)}"
        end
        new(id:, tid:, flags:, nr:, arch:, instruction_pointer: ip, args:, listener:, sizes:, memory_cache:, features:)
      end

      def initialize(id:, tid:, flags:, nr:, arch:, instruction_pointer:, args:, listener:, sizes:, memory_cache:, features:)
        @id = id
        @tid = tid
        @flags = flags
        @nr = nr
        @arch = arch
        @instruction_pointer = instruction_pointer
        @args = args.freeze
        @listener = listener
        @sizes = sizes
        @features = features
        @memory = TargetMemory.new(listener, self, memory_cache)
        @responded = false
        @pointer_read = false
      end

      attr_reader :arch

      def syscall
        Syscalls.name(@nr, @arch)
      end

      def responded?
        @responded
      end

      def valid?
        buffer = [@id].pack("Q<")
        Ioctl.call(@listener, Ioctl::NOTIF_ID_VALID, buffer)
        true
      rescue Errno::EINVAL
        begin
          Ioctl.call(@listener, Ioctl::NOTIF_ID_VALID_OLD, buffer)
          true
        rescue Errno::ENOENT
          false
        end
      rescue Errno::ENOENT
        false
      end

      def read(address, length)
        @memory.read(address, length)
      end

      def read_string(address, max: 4096)
        @memory.read_string(address, max:)
      end
      alias_method :read_cstring, :read_string

      def read_sockaddr(address, length)
        @memory.read_sockaddr(address, length)
      end

      def allow!(value = 0)
        respond!(value:, error: 0, flags: 0)
      end

      def error!(error = Errno::EPERM)
        errno = error.respond_to?(:const_get) ? error::Errno : Integer(error)
        respond!(value: 0, error: -errno, flags: 0)
      end

      def continue!(unsafe: false)
        raise NotSupportedError, "SECCOMP_USER_NOTIF_FLAG_CONTINUE is unavailable" unless @features[:continue]
        warn("seccomp-notify: continuing after reading target memory is subject to TOCTOU; pass unsafe: true to acknowledge") if @pointer_read && !unsafe
        respond!(value: 0, error: 0, flags: Constants::SECCOMP_USER_NOTIF_FLAG_CONTINUE)
      end

      def add_fd!(io, flags: 0, newfd: 0, newfd_flags: 0)
        raise NotSupportedError, "SECCOMP_IOCTL_NOTIF_ADDFD is unavailable" unless @features[:addfd]
        ensure_unresponded!

        addfd_flags = flags
        addfd_flags |= Constants::SECCOMP_ADDFD_FLAG_SEND if @features[:addfd_send]
        buffer = [@id, addfd_flags, io.fileno, newfd, newfd_flags].pack(Structs::ADDFD_FORMAT)
        injected = Ioctl.call(@listener, Ioctl::NOTIF_ADDFD, buffer)
        if @features[:addfd_send]
          @responded = true
        else
          allow!(injected)
        end
        injected
      end

      def kill!(signal = "KILL")
        ensure_unresponded!
        Process.kill(signal, @tid)
        @responded = true
      end

      def mark_pointer_read!
        @pointer_read = true
      end

      private

      def respond!(value:, error:, flags:)
        ensure_unresponded!
        buffer = [@id, value, error, flags].pack(Structs::RESPONSE_FORMAT).ljust(@sizes[:resp], "\0")
        Ioctl.call(@listener, Ioctl.notif_send(@sizes[:resp]), buffer)
        @responded = true
      rescue Errno::ENOENT
        @responded = true
      end

      def ensure_unresponded!
        raise AlreadyRespondedError, "notification #{@id} has already been answered" if @responded
      end
    end
  end
end
