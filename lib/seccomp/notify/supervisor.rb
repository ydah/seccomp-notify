# frozen_string_literal: true

require "timeout"

module Seccomp
  module Notify
    class Supervisor
      USER_OPTIONS = %i[poll_interval default_errno timeout concurrency features].freeze
      EXPECTED_SIZES = {notif: Structs::NOTIF_SIZE, resp: Structs::RESPONSE_SIZE, data: 64}.freeze

      attr_reader :listener, :target_pid

      def self.validate_options!(options)
        unknown = options.keys - USER_OPTIONS
        raise ArgumentError, "unknown supervisor options: #{unknown.join(", ")}" unless unknown.empty?
        if options.key?(:concurrency) && (!options[:concurrency].is_a?(Integer) || !options[:concurrency].positive?)
          raise ArgumentError, "concurrency must be a positive integer"
        end
        if options.key?(:poll_interval) && !valid_duration?(options[:poll_interval], allow_zero: true)
          raise ArgumentError, "poll_interval must be non-negative"
        end
        if options[:timeout] && !valid_duration?(options[:timeout], allow_zero: false)
          raise ArgumentError, "timeout must be positive"
        end
        if options.key?(:features) && !options[:features].is_a?(Hash)
          raise ArgumentError, "features must be a hash"
        end
        return unless options.key?(:default_errno)

        Constants.errno_number(options[:default_errno])
      end

      def self.valid_duration?(value, allow_zero:)
        value.is_a?(Numeric) && value.real? && value.finite? && (allow_zero ? !value.negative? : value.positive?)
      end

      def initialize(listener, target_pid: nil, target_child: nil, poll_interval: 0.1, default_errno: Errno::EPERM,
        timeout: nil, concurrency: 1, features: Notify.features, health_writer: nil)
        self.class.validate_options!(poll_interval:, default_errno:, timeout:, concurrency:, features:)

        @listener = listener
        @target_pid = target_pid
        @target_child = target_child
        @poll_interval = poll_interval
        @default_errno = default_errno
        @timeout = timeout
        @concurrency = concurrency
        @features = features
        @health_writer = health_writer
        @sizes = Notify.notif_sizes
        raise NotSupportedError, "unsupported kernel notification sizes: #{@sizes.inspect}" unless @sizes == EXPECTED_SIZES

        @handlers = {}
        @unknown_handler = ->(request) { request.error!(@default_errno) }
        @error_handler = ->(error, _request) { warn("seccomp-notify supervisor: #{error.full_message(highlight: false, order: :top)}") }
        @receive_mutex = Mutex.new
        @state_mutex = Mutex.new
        @stop = false
        @listener_closed = false
      end

      # Registers a handler for a notified syscall.
      # @param syscall [Symbol]
      # @yieldparam request [Request]
      # @return [Supervisor]
      def on(syscall, &handler)
        raise ArgumentError, "handler block is required" unless handler

        @handlers[syscall.to_sym] = handler
        self
      end

      # Registers the fallback handler for unregistered syscalls.
      # @yieldparam request [Request]
      # @return [Supervisor]
      def on_unknown(&handler)
        raise ArgumentError, "handler block is required" unless handler

        @unknown_handler = handler
        self
      end

      # Registers an exception callback.
      # @yieldparam error [Exception]
      # @yieldparam request [Request]
      # @return [Supervisor]
      def on_error(&handler)
        raise ArgumentError, "handler block is required" unless handler

        @error_handler = handler
        self
      end

      # Runs until the target exits and returns its process status when available.
      # @return [Process::Status, nil]
      def run
        workers = Array.new(@concurrency) { Thread.new { event_loop } }
        status = wait_for_target
        wait_until_listener_closes if @target_pid && !stopped?
        stop
        workers.each(&:join)
        status
      ensure
        stop
        @listener.close unless @listener.closed?
        @health_writer&.close unless @health_writer&.closed?
      end

      def stop
        @state_mutex.synchronize { @stop = true }
      end

      private

      def wait_for_target
        return wait_until_listener_closes unless @target_pid

        loop do
          return if stopped?

          waited = Process.waitpid2(@target_pid, Process::WNOHANG)
          return waited.last if waited
          sleep(@poll_interval)
        end
      rescue Errno::ECHILD
        return if @target_child

        wait_for_non_child
      end

      def wait_for_non_child
        loop do
          return if stopped?
          return if target_zombie?

          Process.kill(0, @target_pid)
          sleep(@poll_interval)
        end
      rescue Errno::ESRCH
        nil
      end

      def target_zombie?
        File.read("/proc/#{@target_pid}/stat").match?(/\A\d+ \(.*\) [ZX] /)
      rescue Errno::ENOENT
        true
      end

      def wait_until_listener_closes
        sleep(@poll_interval) until stopped? || listener_closed?
      end

      def event_loop
        process_one until stopped? || listener_closed?
      rescue IOError, Errno::EBADF, Errno::ENOTCONN
        stop
      rescue StandardError => error
        warn("seccomp-notify worker failed: #{error.message}")
        stop
      end

      def process_one
        request = @receive_mutex.synchronize { receive_request }
        return unless request

        dispatch(request)
      rescue Errno::EINTR
        retry
      rescue Errno::EAGAIN
        mark_listener_closed if Libc.poll_hup?(@listener.fileno)
        nil
      rescue Errno::ENOENT
        mark_listener_closed if Libc.poll_hup?(@listener.fileno)
        nil
      end

      def receive_request
        return unless IO.select([@listener], nil, nil, @poll_interval)
        if Libc.poll_hup?(@listener.fileno)
          mark_listener_closed
          return
        end

        buffer = "\0" * @sizes[:notif]
        Ioctl.call(@listener, Ioctl::NOTIF_RECV, buffer)
        Request.from_binary(
          buffer,
          listener: @listener,
          sizes: @sizes,
          memory_cache: nil,
          memory_cache_mutex: nil,
          features: @features
        )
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
        begin
          request&.error!(@default_errno) unless request&.responded?
        ensure
          request&.close
        end
      end

      def stopped?
        @state_mutex.synchronize { @stop }
      end

      def listener_closed?
        @state_mutex.synchronize { @listener_closed }
      end

      def mark_listener_closed
        @state_mutex.synchronize { @listener_closed = true }
      end
    end
  end
end
