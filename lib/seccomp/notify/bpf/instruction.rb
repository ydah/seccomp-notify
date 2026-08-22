# frozen_string_literal: true

module Seccomp
  module Notify
    module BPF
      Instruction = Struct.new(:code, :jt, :jf, :k, keyword_init: true) do
        def to_binary
          [code, jt, jf, k].pack(Structs::INSTRUCTION_FORMAT)
        end
      end
    end
  end
end
