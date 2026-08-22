# frozen_string_literal: true

require "timeout"

module Seccomp
  module Notify
    module Features
      module_function

      def detect
        disabled = ENV.fetch("SECCOMP_NOTIFY_DISABLE_FEATURES", "").split(",").map(&:strip)
        result = {user_notif: supported?, continue: false, addfd: false, addfd_send: false, wait_killable_recv: false}
        return result.freeze unless result[:user_notif]

        result[:continue] = probe_response(Constants::SECCOMP_USER_NOTIF_FLAG_CONTINUE)
        result[:addfd] = probe_addfd(0)
        result[:addfd_send] = probe_addfd(Constants::SECCOMP_ADDFD_FLAG_SEND)
        result[:wait_killable_recv] = probe_install(Constants::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV)
        disabled.each { |name| result[name.to_sym] = false if result.key?(name.to_sym) }
        result[:addfd_send] = false unless result[:addfd]
        result.freeze
      end

      def supported?
        Libc.notif_sizes
        true
      rescue SystemCallError, NotSupportedError
        false
      end

      def probe_response(flags)
        probe do |listener, request|
          response = [request.unpack1("Q<"), 0, 0, flags].pack(Structs::RESPONSE_FORMAT)
          Ioctl.call(listener, Ioctl::NOTIF_SEND, response)
        end
      end

      def probe_addfd(flags)
        File.open("/dev/null") do |source|
          probe do |listener, request|
            id = request.unpack1("Q<")
            injected = Ioctl.call(listener, Ioctl::NOTIF_ADDFD, [id, flags, source.fileno, 0, 0].pack(Structs::ADDFD_FORMAT))
            Ioctl.call(listener, Ioctl::NOTIF_SEND, [id, injected, 0, 0].pack(Structs::RESPONSE_FORMAT)) if flags.zero?
          end
        end
      end

      def probe_install(flags)
        parent, child = UNIXSocket.pair
        pid = fork do
          parent.close
          listener = Filter.install!(BPF::Builder.new(Policy.new { notify :getpid }).build, flags:)
          FdPassing.send_fd(child, listener)
          exit! 0
        rescue SystemCallError
          exit! 1
        end
        child.close
        listener = FdPassing.recv_fd(parent, timeout: 2)
        listener.close
        status = wait_for_probe(pid)
        status.success?
      rescue EOFError, Timeout::Error
        terminate_probe(pid)
        false
      ensure
        parent&.close unless parent&.closed?
      end

      def probe
        parent, child = UNIXSocket.pair
        pid = fork do
          parent.close
          listener = Filter.install!(BPF::Builder.new(Policy.new { notify :getpid }).build)
          FdPassing.send_fd(child, listener)
          Libc::SYSCALL.call(Syscalls.number(:getpid), 0, 0, 0)
          exit! 0
        rescue StandardError
          exit! 1
        end
        child.close
        listener = FdPassing.recv_fd(parent, timeout: 2)
        request = "\0" * Structs::NOTIF_SIZE
        Ioctl.call(listener, Ioctl::NOTIF_RECV, request)
        yield listener, request
        status = wait_for_probe(pid)
        status.success?
      rescue SystemCallError, EOFError, Timeout::Error
        terminate_probe(pid)
        false
      ensure
        listener&.close unless listener&.closed?
        parent&.close unless parent&.closed?
      end

      def wait_for_probe(pid)
        Timeout.timeout(2) { Process.waitpid2(pid).last }
      end

      def terminate_probe(pid)
        Process.kill("KILL", pid) rescue nil
        Process.waitpid(pid) rescue nil
      end
    end
  end
end
