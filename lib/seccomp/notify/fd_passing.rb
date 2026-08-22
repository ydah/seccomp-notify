# frozen_string_literal: true

require "socket"
require "timeout"

module Seccomp
  module Notify
    module FdPassing
      module_function

      def send_fd(socket, io)
        socket.sendmsg("\0", 0, nil, Socket::AncillaryData.unix_rights(io))
      end

      def recv_fd(socket, timeout: 10)
        raise Timeout::Error, "timed out waiting for listener fd" unless IO.select([socket], nil, nil, timeout)

        _message, _address, _flags, control = socket.recvmsg(1, 0, 64, scm_rights: true)
        raise EOFError, "message did not contain a file descriptor" unless control

        io = control.unix_rights.first
        raise EOFError, "message did not contain a file descriptor" unless io

        io
      end
    end
  end
end
