# frozen_string_literal: true

require "fiddle"

module Seccomp
  module Notify
    module Ioctl
      NONE = 0
      WRITE = 1
      READ = 2
      MAGIC = "!".ord

      module_function

      def ioc(dir, type, nr, size)
        (dir << 30) | (size << 16) | (type << 8) | nr
      end

      NOTIF_RECV = ioc(READ | WRITE, MAGIC, 0, 80)
      NOTIF_SEND = ioc(READ | WRITE, MAGIC, 1, 24)
      NOTIF_ID_VALID = ioc(WRITE, MAGIC, 2, 8)
      NOTIF_ID_VALID_OLD = ioc(READ, MAGIC, 2, 8)
      NOTIF_ADDFD = ioc(WRITE, MAGIC, 3, 24)
      NOTIF_SET_FLAGS = ioc(WRITE, MAGIC, 4, 8)

      def notif_recv(size)
        ioc(READ | WRITE, MAGIC, 0, size)
      end

      def notif_send(size)
        ioc(READ | WRITE, MAGIC, 1, size)
      end

      def call(io, request, buffer)
        result = Libc.ioctl(io.fileno, request, buffer)
        return result unless result.negative?

        raise SystemCallError.new("ioctl(0x#{request.to_s(16)})", Fiddle.last_error)
      end
    end
  end
end
