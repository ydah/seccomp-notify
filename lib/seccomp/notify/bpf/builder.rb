# frozen_string_literal: true

module Seccomp
  module Notify
    module BPF
      class Builder
        LINEAR_LIMIT = 4
        AUDIT_ARCHES = {x86_64: Constants::AUDIT_ARCH_X86_64, aarch64: Constants::AUDIT_ARCH_AARCH64}.freeze

        def initialize(policy, arch: Libc.architecture, transfer_fd: nil)
          raise NotSupportedError, "unsupported architecture: #{arch}" unless AUDIT_ARCHES.key?(arch)
          raise ArgumentError, "transfer_fd must be a non-negative integer" if transfer_fd && (!transfer_fd.is_a?(Integer) || transfer_fd.negative?)

          @policy = policy
          @arch = arch
          @transfer_fd = transfer_fd
        end

        def build
          decisions = @policy.decisions(@arch)
          if @transfer_fd.nil? && @policy.default_action != Constants::SECCOMP_RET_ALLOW && !@policy.notified?(:sendmsg)
            decisions[Syscalls.number(:sendmsg, @arch)] = Constants::SECCOMP_RET_ALLOW
          end
          body = decisions.length <= LINEAR_LIMIT ? linear(decisions) : tree(decisions.sort)
          conditions = @policy.conditional_notifications(@arch)
          bootstrap_first = @transfer_fd && conditions.any? { |number, _argument, _mask| number == Syscalls.number(:sendmsg, @arch) }
          conditional = conditional_notifications(conditions, decisions)
          bootstrap = bootstrap_first ? transfer_allowance + conditional : conditional + transfer_allowance
          Program.new(prologue + bootstrap + body)
        end

        private

        def prologue
          instructions = [
            ins(Constants::BPF_LD_W_ABS, 0, 0, Constants::OFF_ARCH),
            ins(Constants::BPF_JMP_JEQ_K, 1, 0, AUDIT_ARCHES.fetch(@arch)),
            ins(Constants::BPF_RET_K, 0, 0, Constants::SECCOMP_RET_KILL_PROCESS),
            ins(Constants::BPF_LD_W_ABS, 0, 0, Constants::OFF_NR)
          ]
          if @arch == :x86_64
            instructions << ins(Constants::BPF_JMP_JGE_K, 0, 1, Constants::X32_SYSCALL_BIT)
            instructions << ins(Constants::BPF_RET_K, 0, 0, Constants::SECCOMP_RET_KILL_PROCESS)
          end
          instructions
        end

        def linear(decisions)
          decisions.flat_map do |number, action|
            [ins(Constants::BPF_JMP_JEQ_K, 0, 1, number), ins(Constants::BPF_RET_K, 0, 0, action)]
          end << ins(Constants::BPF_RET_K, 0, 0, @policy.default_action)
        end

        def transfer_allowance
          return [] unless @transfer_fd

          conditional(Syscalls.number(:sendmsg, @arch), 0, @transfer_fd, Constants::BPF_JMP_JEQ_K)
        end

        def conditional_notifications(conditions, decisions)
          last_condition = {}
          conditions.each_with_index { |(number, _argument, _mask), index| last_condition[number] = index }
          conditions.each_with_index.flat_map do |(number, argument, mask), index|
            fallback = decisions.fetch(number, @policy.default_action) if last_condition.fetch(number) == index
            conditional(number, argument, mask, Constants::BPF_JMP_JSET_K, fallback:)
          end
        end

        def conditional(number, argument, value, comparison, fallback: nil)
          if fallback
            return [
              ins(Constants::BPF_JMP_JEQ_K, 0, 4, number),
              ins(Constants::BPF_LD_W_ABS, 0, 0, Constants::OFF_ARGS + argument * 8),
              ins(comparison, 0, 1, value),
              ins(Constants::BPF_RET_K, 0, 0, Constants::SECCOMP_RET_USER_NOTIF),
              ins(Constants::BPF_RET_K, 0, 0, fallback),
              ins(Constants::BPF_LD_W_ABS, 0, 0, Constants::OFF_NR)
            ]
          end

          [
            ins(Constants::BPF_JMP_JEQ_K, 0, 3, number),
            ins(Constants::BPF_LD_W_ABS, 0, 0, Constants::OFF_ARGS + argument * 8),
            ins(comparison, 0, 1, value),
            ins(Constants::BPF_RET_K, 0, 0, comparison == Constants::BPF_JMP_JEQ_K ? Constants::SECCOMP_RET_ALLOW : Constants::SECCOMP_RET_USER_NOTIF),
            ins(Constants::BPF_LD_W_ABS, 0, 0, Constants::OFF_NR)
          ]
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
