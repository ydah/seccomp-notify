# frozen_string_literal: true

require "socket"
require "ipaddr"

module Seccomp
  module Notify
    class TargetMemory
      PAGE_SIZE = 4096
      SOCKADDR_STORAGE_SIZE = 128

      def initialize(listener, request, _cache = nil, _cache_mutex = nil)
        @listener = listener
        @request = request
        @memory = nil
      end

      def close
        @memory&.close unless @memory&.closed?
      end

      def read(address, length)
        raise ArgumentError, "length must be non-negative" if length.negative?

        data = memory.pread(length, address)
        raise MemoryReadError, "short read from target memory" unless data.bytesize == length
        raise StaleNotificationError, "notification is no longer valid" unless @request.valid?

        @request.mark_pointer_read!
        data
      rescue EOFError, Errno::EIO, Errno::EFAULT, Errno::ENOENT, Errno::EACCES => error
        raise MemoryReadError, error.message
      end

      def read_string(address, max: PAGE_SIZE)
        raise ArgumentError, "max must be positive" unless max.positive?

        result = +""
        while result.bytesize < max
          length = [PAGE_SIZE - ((address + result.bytesize) % PAGE_SIZE), max - result.bytesize].min
          chunk = read(address + result.bytesize, length)
          nul = chunk.index("\0")
          return result << chunk.byteslice(0, nul) if nul

          result << chunk
        end
        raise MemoryReadError, "NUL terminator not found within #{max} bytes"
      end

      def read_sockaddr(address, length)
        raise MemoryReadError, "sockaddr is shorter than sa_family" if length < 2
        raise MemoryReadError, "sockaddr is longer than sockaddr_storage" if length > SOCKADDR_STORAGE_SIZE

        bytes = read(address, length)
        case bytes.unpack1("S<")
        when Socket::AF_INET
          raise MemoryReadError, "short AF_INET sockaddr" if length < 16
          port = bytes.unpack1("@2n")
          host = IPAddr.ntop(bytes.byteslice(4, 4))
          Addrinfo.new(Socket.sockaddr_in(port, host), Socket::AF_INET, 0, 0)
        when Socket::AF_INET6
          raise MemoryReadError, "short AF_INET6 sockaddr" if length < 28
          port = bytes.unpack1("@2n")
          host = IPAddr.ntop(bytes.byteslice(8, 16))
          scope = bytes.unpack1("@24L<")
          host = "#{host}%#{scope}" unless scope.zero?
          Addrinfo.new(Socket.sockaddr_in(port, host), Socket::AF_INET6, 0, 0)
        when Socket::AF_UNIX
          raw_path = bytes.byteslice(2..).to_s
          path = raw_path.start_with?("\0") ? raw_path : raw_path.split("\0", 2).first
          Addrinfo.unix(path)
        else
          raise MemoryReadError, "unsupported sockaddr family #{bytes.unpack1("S<")}"
        end
      end

      private

      def memory
        @memory ||= File.open("/proc/#{@request.tid}/mem", File::RDONLY)
      end
    end
  end
end
