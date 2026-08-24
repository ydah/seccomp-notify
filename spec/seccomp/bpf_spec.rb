# frozen_string_literal: true

RSpec.describe Seccomp::Notify::BPF::Builder do
  def execute(program, arch:, number:, args: [])
    accumulator = 0
    pc = 0
    loop do
      instruction = program.instructions.fetch(pc)
      case instruction.code
      when Seccomp::Notify::Constants::BPF_LD_W_ABS
        accumulator = if instruction.k == Seccomp::Notify::Constants::OFF_ARCH
          arch
        elsif instruction.k == Seccomp::Notify::Constants::OFF_NR
          number
        else
          args.fetch((instruction.k - Seccomp::Notify::Constants::OFF_ARGS) / 8, 0) & 0xffff_ffff
        end
        pc += 1
      when Seccomp::Notify::Constants::BPF_JMP_JEQ_K
        pc += (accumulator == instruction.k ? instruction.jt : instruction.jf) + 1
      when Seccomp::Notify::Constants::BPF_JMP_JGE_K
        pc += (accumulator >= instruction.k ? instruction.jt : instruction.jf) + 1
      when Seccomp::Notify::Constants::BPF_JMP_JSET_K
        pc += ((accumulator & instruction.k).positive? ? instruction.jt : instruction.jf) + 1
      when Seccomp::Notify::Constants::BPF_JMP_JA
        pc += instruction.k + 1
      when Seccomp::Notify::Constants::BPF_RET_K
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

    constants = Seccomp::Notify::Constants
    expect(execute(program, arch: constants::AUDIT_ARCH_I386, number: 257)).to eq(constants::SECCOMP_RET_KILL_PROCESS)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: constants::X32_SYSCALL_BIT | 257)).to eq(constants::SECCOMP_RET_KILL_PROCESS)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: 257)).to eq(constants::SECCOMP_RET_USER_NOTIF)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: 42)).to eq(constants::SECCOMP_RET_ERRNO | Errno::EACCES::Errno)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: 1)).to eq(constants::SECCOMP_RET_ALLOW)
  end

  it "uses a working binary tree for large policies" do
    names = Seccomp::Notify::Syscalls::X86_64.keys.reject { |name| %i[sendmsg io_uring_setup].include?(name) }.first(65)
    program = described_class.new(Seccomp::Notify::Policy.new { notify(*names) }, arch: :x86_64).build
    names.each do |name|
      number = Seccomp::Notify::Syscalls.number(name, :x86_64)
      constants = Seccomp::Notify::Constants
      expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number:)).to eq(constants::SECCOMP_RET_USER_NOTIF)
    end
  end

  it "reserves only fcntl for listener transfer" do
    expect { described_class.new(Seccomp::Notify::Policy.new { notify :sendmsg }).build }.not_to raise_error
    expect { Seccomp::Notify::Policy.new { deny :sendmsg } }.not_to raise_error
    expect { Seccomp::Notify::Policy.new { notify :fcntl } }.to raise_error(Seccomp::Notify::InvalidPolicyError)
  end

  it "filters notifications by syscall argument bits" do
    constants = Seccomp::Notify::Constants
    policy = Seccomp::Notify::Policy.new { notify_if :openat, argument: 2, mask: 0x241 }
    program = described_class.new(policy, arch: :x86_64).build

    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: 257, args: [0, 0, 0])).to eq(constants::SECCOMP_RET_ALLOW)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: 257, args: [0, 0, 0x40])).to eq(constants::SECCOMP_RET_USER_NOTIF)
  end

  it "checks every condition for one syscall before using the default" do
    constants = Seccomp::Notify::Constants
    policy = Seccomp::Notify::Policy.new do
      notify_if :openat, argument: 1, mask: 0x01
      notify_if :openat, argument: 2, mask: 0x40
    end
    program = described_class.new(policy, arch: :x86_64).build

    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: 257, args: [0, 0, 0])).to eq(constants::SECCOMP_RET_ALLOW)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: 257, args: [0, 0, 0x40])).to eq(constants::SECCOMP_RET_USER_NOTIF)
  end

  it "allows sendmsg only on the listener transfer socket" do
    constants = Seccomp::Notify::Constants
    policy = Seccomp::Notify::Policy.new { notify :sendmsg }
    program = described_class.new(policy, arch: :x86_64, transfer_fd: 7).build
    number = Seccomp::Notify::Syscalls.number(:sendmsg, :x86_64)

    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number:, args: [7])).to eq(constants::SECCOMP_RET_ALLOW)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number:, args: [8])).to eq(constants::SECCOMP_RET_USER_NOTIF)
  end

  it "allows listener transfer before evaluating a conditional sendmsg rule" do
    constants = Seccomp::Notify::Constants
    policy = Seccomp::Notify::Policy.new { notify_if :sendmsg, argument: 1, mask: 1 }
    program = described_class.new(policy, arch: :x86_64, transfer_fd: 7).build
    number = Seccomp::Notify::Syscalls.number(:sendmsg, :x86_64)

    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number:, args: [7, 1])).to eq(constants::SECCOMP_RET_ALLOW)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number:, args: [8, 1])).to eq(constants::SECCOMP_RET_USER_NOTIF)
  end

  it "preserves the sendmsg bootstrap allowance under a restrictive default" do
    constants = Seccomp::Notify::Constants
    policy = Seccomp::Notify::Policy.new(default: :errno) { notify_if :sendmsg, argument: 1, mask: 1 }
    program = described_class.new(policy, arch: :x86_64).build
    number = Seccomp::Notify::Syscalls.number(:sendmsg, :x86_64)

    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number:, args: [7, 0])).to eq(constants::SECCOMP_RET_ALLOW)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number:, args: [7, 1])).to eq(constants::SECCOMP_RET_USER_NOTIF)
  end

  it "allows listener transfer under a restrictive default" do
    program = described_class.new(Seccomp::Notify::Policy.new(default: :errno), arch: :x86_64).build
    constants = Seccomp::Notify::Constants
    sendmsg = Seccomp::Notify::Syscalls.number(:sendmsg, :x86_64)
    fcntl = Seccomp::Notify::Syscalls.number(:fcntl, :x86_64)

    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: sendmsg)).to eq(constants::SECCOMP_RET_ALLOW)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: fcntl)).to eq(constants::SECCOMP_RET_ALLOW)
    expect(execute(program, arch: constants::AUDIT_ARCH_X86_64, number: 1)).to eq(constants::SECCOMP_RET_ERRNO | Errno::EPERM::Errno)
  end

  it "rejects programs beyond the kernel instruction limit" do
    constants = Seccomp::Notify::Constants
    instruction = Seccomp::Notify::BPF::Instruction.new(code: constants::BPF_RET_K, jt: 0, jf: 0, k: constants::SECCOMP_RET_ALLOW)
    expect { Seccomp::Notify::BPF::Program.new(Array.new(constants::BPF_MAXINSNS + 1, instruction)) }
      .to raise_error(Seccomp::Notify::FilterTooLargeError)
  end

  it "rejects unknown architectures and invalid errno values" do
    expect { described_class.new(Seccomp::Notify::Policy.new, arch: :mips) }
      .to raise_error(Seccomp::Notify::NotSupportedError)
    expect { Seccomp::Notify::Policy.new { deny :openat, errno: 0 } }.to raise_error(ArgumentError)
    expect { Seccomp::Notify::Policy.new { deny :openat, errno: 4096 } }.to raise_error(ArgumentError)
    expect { Seccomp::Notify::Policy.new(flags: "log") }.to raise_error(ArgumentError)
    expect { Seccomp::Notify::Policy.new(flags: 1 << 31) }.to raise_error(Seccomp::Notify::InvalidPolicyError)
  end

  it "rejects conflicting policy actions" do
    expect { Seccomp::Notify::Policy.new { notify :openat; deny :openat } }
      .to raise_error(Seccomp::Notify::InvalidPolicyError, /both notified and denied/)
    expect { Seccomp::Notify::Policy.new { notify_if :openat, argument: 0, mask: 1; deny :openat } }
      .to raise_error(Seccomp::Notify::InvalidPolicyError, /both notified and denied/)
  end
end
