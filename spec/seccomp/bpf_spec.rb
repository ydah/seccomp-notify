# frozen_string_literal: true

RSpec.describe Seccomp::Notify::BPF::Builder do
  C = Seccomp::Notify::Constants

  def execute(program, arch:, number:)
    accumulator = 0
    pc = 0
    loop do
      instruction = program.instructions.fetch(pc)
      case instruction.code
      when C::BPF_LD_W_ABS
        accumulator = instruction.k == C::OFF_ARCH ? arch : number
        pc += 1
      when C::BPF_JMP_JEQ_K
        pc += (accumulator == instruction.k ? instruction.jt : instruction.jf) + 1
      when C::BPF_JMP_JGE_K
        pc += (accumulator >= instruction.k ? instruction.jt : instruction.jf) + 1
      when C::BPF_JMP_JA
        pc += instruction.k + 1
      when C::BPF_RET_K
        return instruction.k
      end
    end
  end

  it "serializes instructions and a stable sock_fprog" do
    program = described_class.new(Seccomp::Notify::Policy.new { notify :openat }).build
    expect(program.to_binary.bytesize).to eq(program.instructions.length * 8)
    expect(program.to_sock_fprog.bytesize).to eq(16)
    GC.start
    expect(program.to_sock_fprog.unpack1("S<")).to eq(program.instructions.length)
  end

  it "kills the wrong architecture and routes matching syscalls" do
    policy = Seccomp::Notify::Policy.new { notify :openat; deny :connect, errno: Errno::EACCES }
    program = described_class.new(policy, arch: :x86_64).build

    expect(execute(program, arch: C::AUDIT_ARCH_I386, number: 257)).to eq(C::SECCOMP_RET_KILL_PROCESS)
    expect(execute(program, arch: C::AUDIT_ARCH_X86_64, number: 257)).to eq(C::SECCOMP_RET_USER_NOTIF)
    expect(execute(program, arch: C::AUDIT_ARCH_X86_64, number: 42)).to eq(C::SECCOMP_RET_ERRNO | Errno::EACCES::Errno)
    expect(execute(program, arch: C::AUDIT_ARCH_X86_64, number: 1)).to eq(C::SECCOMP_RET_ALLOW)
  end

  it "uses a working binary tree for large policies" do
    names = Seccomp::Notify::Syscalls::X86_64.keys.reject { |name| %i[sendmsg io_uring_setup].include?(name) }.first(65)
    program = described_class.new(Seccomp::Notify::Policy.new { notify(*names) }, arch: :x86_64).build
    names.each do |name|
      number = Seccomp::Notify::Syscalls.number(name, :x86_64)
      expect(execute(program, arch: C::AUDIT_ARCH_X86_64, number:)).to eq(C::SECCOMP_RET_USER_NOTIF)
    end
  end

  it "rejects sendmsg even when added after policy construction" do
    policy = Seccomp::Notify::Policy.new
    policy.notify(:sendmsg)
    expect { described_class.new(policy).build }.to raise_error(Seccomp::Notify::InvalidPolicyError)
  end
end
