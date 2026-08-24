# frozen_string_literal: true

require "fiddle"

module Seccomp
  module Notify
    module Libc
      HANDLE = Fiddle.dlopen(nil)
      SYSCALL = Fiddle::Function.new(
        HANDLE["syscall"],
        [Fiddle::TYPE_LONG] * 4,
        Fiddle::TYPE_LONG,
        need_gvl: true
      )
      PRCTL = Fiddle::Function.new(
        HANDLE["prctl"],
        [Fiddle::TYPE_INT] * 5,
        Fiddle::TYPE_INT
      )
      IOCTL = Fiddle::Function.new(
        HANDLE["ioctl"],
        [Fiddle::TYPE_INT, Fiddle::TYPE_LONG, Fiddle::TYPE_VOIDP],
        Fiddle::TYPE_INT
      )
      POLL = Fiddle::Function.new(
        HANDLE["poll"],
        [Fiddle::TYPE_VOIDP, Fiddle::TYPE_LONG, Fiddle::TYPE_INT],
        Fiddle::TYPE_INT
      )

      module_function

      def architecture
        @architecture ||= case RUBY_PLATFORM
        when /x86_64/
          :x86_64
        when /aarch64|arm64/
          :aarch64
        else
          raise NotSupportedError, "unsupported architecture: #{RUBY_PLATFORM}"
        end
      end

      def prctl(option, arg2 = 0, arg3 = 0, arg4 = 0, arg5 = 0)
        PRCTL.call(option, arg2, arg3, arg4, arg5)
      end

      def seccomp(operation, flags, buffer = 0)
        with_pointer(buffer) do |pointer|
          SYSCALL.call(Constants::SYS_SECCOMP.fetch(architecture), operation, flags, pointer.to_i)
        end
      end

      def tgkill(tgid, tid, signal)
        result = SYSCALL.call(Constants::SYS_TGKILL.fetch(architecture), tgid, tid, signal)
        raise SystemCallError.new("tgkill", Fiddle.last_error) if result.negative?

        result
      end

      def ioctl(fd, request, buffer)
        with_pointer(buffer) { |pointer| IOCTL.call(fd, request, pointer) }
      end

      def poll_hup?(fd)
        buffer = [fd, 1, 0].pack("l<s<s<")
        result = with_pointer(buffer) { |pointer| POLL.call(pointer, 1, 0) }
        raise SystemCallError.new("poll", Fiddle.last_error) if result.negative?

        revents = buffer.unpack1("@6S<")
        (revents & 0x10).positive? && (revents & 0x01).zero?
      end

      def notif_sizes
        buffer = "\0" * 6
        result = seccomp(Constants::SECCOMP_GET_NOTIF_SIZES, 0, buffer)
        raise SystemCallError.new("seccomp(GET_NOTIF_SIZES)", Fiddle.last_error) if result.negative?

        notif, resp, data = buffer.unpack("S<S<S<")
        {notif: notif, resp: resp, data: data}.freeze
      end

      def with_pointer(buffer)
        return yield buffer unless buffer.is_a?(String)

        pointer = Fiddle::Pointer.malloc(buffer.bytesize)
        pointer[0, buffer.bytesize] = buffer
        yield(pointer).tap { buffer.replace(pointer[0, buffer.bytesize]) }
      end
      private_class_method :with_pointer
    end
  end
end
