# frozen_string_literal: true

module Seccomp
  module Notify
    module Filter
      module_function

      def install!(program, flags: 0, raw: false)
        unless Libc.prctl(Constants::PR_SET_NO_NEW_PRIVS, 1).zero?
          raise SystemCallError.new("prctl(PR_SET_NO_NEW_PRIVS)", Fiddle.last_error)
        end

        filter_flags = flags | Constants::SECCOMP_FILTER_FLAG_NEW_LISTENER
        fd = Libc.seccomp(Constants::SECCOMP_SET_MODE_FILTER, filter_flags, program.to_sock_fprog)
        raise SystemCallError.new("seccomp(SET_MODE_FILTER)", Fiddle.last_error) if fd.negative?

        raw ? fd : IO.for_fd(fd, "r")
      end
    end
  end
end
