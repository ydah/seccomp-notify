# frozen_string_literal: true

module Seccomp
  module Notify
    class Request
      attr_reader :id, :tid, :flags, :nr, :instruction_pointer, :args
      alias_method :pid, :tid

      def self.from_binary(binary, listener:, sizes:, memory_cache:, memory_cache_mutex:, features:)
        id, tid, flags, nr, audit_arch, ip, *args = binary.unpack(Structs::NOTIF_FORMAT)
        arch = case audit_arch
        when Constants::AUDIT_ARCH_X86_64 then :x86_64
        when Constants::AUDIT_ARCH_AARCH64 then :aarch64
        else raise NotSupportedError, "unsupported audit architecture 0x#{audit_arch.to_s(16)}"
        end
        new(id:, tid:, flags:, nr:, arch:, instruction_pointer: ip, args:, listener:, sizes:, memory_cache:, memory_cache_mutex:, features:)
      end

      def initialize(id:, tid:, flags:, nr:, arch:, instruction_pointer:, args:, listener:, sizes:, memory_cache:, memory_cache_mutex:, features:)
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
        @memory = TargetMemory.new(listener, self, memory_cache, memory_cache_mutex)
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
        validate_id(Ioctl::NOTIF_ID_VALID, buffer)
        true
      rescue Errno::EINVAL
        begin
          validate_id(Ioctl::NOTIF_ID_VALID_OLD, buffer)
          true
        rescue Errno::ENOENT
          false
        end
      rescue Errno::ENOENT
        false
      end

      # Reads bytes from target memory and revalidates the notification afterward.
      # @return [String]
      def read(address, length)
        @memory.read(address, length)
      end

      # Reads a NUL-terminated string from target memory.
      # @return [String]
      def read_string(address, max: 4096)
        @memory.read_string(address, max:)
      end
      alias_method :read_cstring, :read_string

      # Decodes an AF_INET, AF_INET6, or AF_UNIX socket address.
      # @return [Addrinfo]
      def read_sockaddr(address, length)
        @memory.read_sockaddr(address, length)
      end

      # Emulates a successful syscall return.
      # @return [void]
      def allow!(value = 0)
        unless value.is_a?(Integer) && (-(1 << 63)...(1 << 63)).cover?(value) && !(-Constants::MAX_ERRNO..-1).cover?(value)
          raise ArgumentError, "value must be a signed 64-bit integer outside the errno range"
        end

        respond!(value:, error: 0, flags: 0)
      end

      # Emulates a failed syscall return.
      # @return [void]
      def error!(error = Errno::EPERM)
        errno = Constants.errno_number(error)
        respond!(value: 0, error: -errno, flags: 0)
      end

      # Lets the kernel execute the original syscall.
      # @param unsafe [Boolean] acknowledges pointer-read TOCTOU risk
      # @return [void]
      def continue!(unsafe: false)
        raise NotSupportedError, "SECCOMP_USER_NOTIF_FLAG_CONTINUE is unavailable" unless @features[:continue]
        warn("seccomp-notify: continuing after reading target memory is subject to TOCTOU; pass unsafe: true to acknowledge") if @pointer_read && !unsafe
        respond!(value: 0, error: 0, flags: Constants::SECCOMP_USER_NOTIF_FLAG_CONTINUE)
      end

      # Injects an open file descriptor into the target.
      # @return [Integer] the target file descriptor number
      def add_fd!(io, flags: 0, newfd: 0, newfd_flags: 0)
        raise NotSupportedError, "SECCOMP_IOCTL_NOTIF_ADDFD is unavailable" unless @features[:addfd]
        ensure_unresponded!
        unless [flags, newfd, newfd_flags].all? { |value| value.is_a?(Integer) } && (0..0xffff_ffff).cover?(newfd)
          raise ArgumentError, "flags and fd values must be unsigned integers"
        end
        unless (flags & ~Constants::SECCOMP_ADDFD_FLAG_SETFD).zero?
          raise ArgumentError, "flags may only contain SECCOMP_ADDFD_FLAG_SETFD"
        end
        unless (newfd_flags & ~Constants::O_CLOEXEC).zero?
          raise ArgumentError, "newfd_flags may only contain O_CLOEXEC"
        end
        if (flags & Constants::SECCOMP_ADDFD_FLAG_SETFD).zero? && !newfd.zero?
          raise ArgumentError, "newfd requires SECCOMP_ADDFD_FLAG_SETFD"
        end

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
        signal = Signal.list.fetch(signal.to_s.delete_prefix("SIG")) { raise ArgumentError, "unknown signal: #{signal.inspect}" } unless signal.is_a?(Integer)
        tgid = Integer(File.read("/proc/#{@tid}/status")[/^Tgid:\s+(\d+)/, 1])
        Libc.tgkill(tgid, @tid, signal)
        error!
      end

      def mark_pointer_read!
        @pointer_read = true
      end

      def close
        @memory.close
      end

      private

      def validate_id(request, buffer)
        Ioctl.call(@listener, request, buffer)
      rescue Errno::EINTR
        retry
      end

      def respond!(value:, error:, flags:)
        ensure_unresponded!
        buffer = [@id, value, error, flags].pack(Structs::RESPONSE_FORMAT).ljust(@sizes[:resp], "\0")
        Ioctl.call(@listener, Ioctl::NOTIF_SEND, buffer)
        @responded = true
      rescue Errno::EINTR
        retry
      rescue Errno::ENOENT
        @responded = true
      end

      def ensure_unresponded!
        raise AlreadyRespondedError, "notification #{@id} has already been answered" if @responded
      end
    end
  end
end
