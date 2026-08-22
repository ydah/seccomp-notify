# frozen_string_literal: true

module Seccomp
  module Notify
    class Error < StandardError; end
    class NotSupportedError < Error; end
    class InvalidPolicyError < Error; end
    class FilterTooLargeError < Error; end
    class AlreadyRespondedError < Error; end
    class StaleNotificationError < Error; end
    class MemoryReadError < Error; end
  end
end
