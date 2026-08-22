# frozen_string_literal: true

require "timeout"

module Seccomp
  module Notify
    class Supervisor
      attr_reader :listener, :target_pid

      def initialize(listener, target_pid: nil, poll_interval: 0.1, default_errno: Errno::EPERM,
        timeout: nil, concurrency: 1, features: Notify.features, health_writer: nil)
        raise ArgumentError, "concurrency must be positive" unless concurrency.positive?

        @listener = listener
        @target_pid = target_pid
        @poll_interval = poll_interval
        @default_errno = default_errno
        @timeout = timeout
        @concurrency = concurrency
        @features = features
        @health_writer = health_writer
        @sizes = Notify.notif_sizes
        raise NotSupportedError, "kernel notification structure is smaller than expected" if @sizes[:notif] < Structs::NOTIF_SIZE || @sizes[:resp] < Structs::RESPONSE_SIZE

        @handlers = {}
        @unknown_handler = ->(request) { request.error!(@default_errno) }
        @error_handler = ->(error, _request) { warn("seccomp-notify supervisor: #{error.full_message(highlight: false, order: :top)}") }
        @memory_cache = {}
        @stop = false
      end

      # Registers a handler for a notified syscall.
      # @param syscall [Symbol]
      # @yieldparam request [Request]
      # @return [Supervisor]
      def on(syscall, &handler)
        @handlers[syscall.to_sym] = handler
        self
      end

      # Registers the fallback handler for unregistered syscalls.
      # @yieldparam request [Request]
      # @return [Supervisor]
      def on_unknown(&handler)
        @unknown_handler = handler
        self
      end

      # Registers an exception callback.
      # @yieldparam error [Exception]
      # @yieldparam request [Request]
      # @return [Supervisor]
      def on_error(&handler)
        @error_handler = handler
        self
      end

      # Runs until the target exits and returns its process status when available.
      # @return [Process::Status, nil]
      def run
        workers = Array.new(@concurrency) { Thread.new { event_loop } }
        status = wait_for_target
        @stop = true
        workers.each(&:join)
        status
      ensure
        @stop = true
        @memory_cache.each_value { |io| io.close unless io.closed? }
        @listener.close unless @listener.closed?
        @health_writer&.close unless @health_writer&.closed?
      end

      def stop
        @stop = true
      end

      private

      def wait_for_target
        return wait_until_listener_closes unless @target_pid

        loop do
          waited = Process.waitpid2(@target_pid, Process::WNOHANG)
          return waited.last if waited
          sleep(@poll_interval)
        end
      rescue Errno::ECHILD
        wait_for_non_child
      end

      def wait_for_non_child
        loop do
          Process.kill(0, @target_pid)
          sleep(@poll_interval)
        end
      rescue Errno::ESRCH
        nil
      end

      def wait_until_listener_closes
        sleep(@poll_interval) until @stop
      end

      def event_loop
        process_one until @stop
      rescue IOError, Errno::EBADF, Errno::ENOTCONN
        @stop = true
      end

      def process_one
        return unless IO.select([@listener], nil, nil, @poll_interval)

        buffer = "\0" * @sizes[:notif]
        Ioctl.call(@listener, Ioctl.notif_recv(@sizes[:notif]), buffer)
        request = Request.from_binary(buffer, listener: @listener, sizes: @sizes, memory_cache: @memory_cache, features: @features)
        dispatch(request)
      rescue Errno::EINTR
        retry
      rescue Errno::ENOENT
        nil
      end

      def dispatch(request)
        handler = @handlers.fetch(request.syscall, @unknown_handler)
        @timeout ? Timeout.timeout(@timeout) { handler.call(request) } : handler.call(request)
      rescue StandardError => error
        begin
          @error_handler.call(error, request)
        rescue Exception => callback_error # rubocop:disable Lint/RescueException
          warn("seccomp-notify error callback failed: #{callback_error.message}")
        end
      ensure
        request&.error!(@default_errno) unless request&.responded?
      end
    end
  end
end
