# frozen_string_literal: true

require "fiddle"

module Seccomp
  module Notify
    module BPF
      class Program
        attr_reader :instructions

        def initialize(instructions)
          @instructions = instructions.freeze
          raise FilterTooLargeError, "BPF program exceeds #{Constants::BPF_MAXINSNS} instructions" if instructions.length > Constants::BPF_MAXINSNS

          @binary = instructions.map(&:to_binary).join
          @pointer = Fiddle::Pointer[@binary]
          @sock_fprog = [instructions.length, @pointer.to_i].pack(Structs::PROGRAM_FORMAT)
        end

        def to_binary
          @binary
        end

        def to_sock_fprog
          @sock_fprog
        end
      end
    end
  end
end
