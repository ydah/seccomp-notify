# frozen_string_literal: true

module Seccomp
  module Notify
    module BPF
      class Builder
        LINEAR_LIMIT = 64
        AUDIT_ARCHES = {x86_64: Constants::AUDIT_ARCH_X86_64, aarch64: Constants::AUDIT_ARCH_AARCH64}.freeze

        def initialize(policy, arch: Libc.architecture)
          raise NotSupportedError, "unsupported architecture: #{arch}" unless AUDIT_ARCHES.key?(arch)

          @policy = policy
          @arch = arch
        end

        def build
          decisions = @policy.decisions(@arch)
          body = decisions.length <= LINEAR_LIMIT ? linear(decisions) : tree(decisions.sort)
          Program.new(prologue + body)
        end

        private

        def prologue
          [
            ins(Constants::BPF_LD_W_ABS, 0, 0, Constants::OFF_ARCH),
            ins(Constants::BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCHES.fetch(@arch)),
            ins(Constants::BPF_RET_K, 0, 0, Constants::SECCOMP_RET_KILL_PROCESS),
            ins(Constants::BPF_LD_W_ABS, 0, 0, Constants::OFF_NR)
          ]
        end

        def linear(decisions)
          decisions.flat_map do |number, action|
            [ins(Constants::BPF_JMP_JEQ_K, 0, 1, number), ins(Constants::BPF_RET_K, 0, 0, action)]
          end << ins(Constants::BPF_RET_K, 0, 0, @policy.default_action)
        end

        def tree(decisions)
          return [ins(Constants::BPF_RET_K, 0, 0, @policy.default_action)] if decisions.empty?
          return linear(decisions) if decisions.length <= 4

          middle = decisions.length / 2
          left = tree(decisions[...middle])
          right = tree(decisions[middle..])
          pivot = decisions[middle][0]
          [
            ins(Constants::BPF_JMP_JGE_K, 0, 1, pivot),
            ins(Constants::BPF_JMP_JA, 0, 0, 1),
            ins(Constants::BPF_JMP_JA, 0, 0, right.length)
          ] + right + left
        end

        def ins(code, jt, jf, k)
          Instruction.new(code:, jt:, jf:, k:)
        end
      end
    end
  end
end
