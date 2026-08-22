# frozen_string_literal: true

RSpec.describe "self supervision", linux: true do
  def isolated_result
    reader, writer = IO.pipe
    pid = fork do
      reader.close
      yield writer
      exit! 0
    rescue Exception => error # rubocop:disable Lint/RescueException
      writer.puts("error:#{error.class}:#{error.message}")
      exit! 1
    ensure
      writer.close
    end
    writer.close
    result = Timeout.timeout(15) { reader.gets&.chomp }
    status = Process.waitpid2(pid).last
    [result, status]
  ensure
    reader&.close
    Process.kill("KILL", pid) rescue nil
    Process.waitpid(pid) rescue nil
  end

  it "applies configured handlers with a forked supervisor" do
    result, status = isolated_result do |writer|
      policy = Seccomp::Notify::Policy.new { notify :getppid }
      Seccomp::Notify.supervise_self(policy, supervisor: :fork) do |supervisor|
        supervisor.on(:getppid) { |request| request.error!(Errno::EPERM) }
      end
      value = Seccomp::Notify::Libc::SYSCALL.call(Seccomp::Notify::Syscalls.number(:getppid), 0, 0, 0)
      writer.puts("#{value}:#{Fiddle.last_error}")
    end
    expect(status).to be_success
    expect(result).to eq("-1:#{Errno::EPERM::Errno}")
  end

  it "continues syscalls with a spawned clean supervisor" do
    result, status = isolated_result do |writer|
      policy = Seccomp::Notify::Policy.new { notify :getppid }
      Seccomp::Notify.supervise_self(policy, supervisor: :spawn)
      value = Seccomp::Notify::Libc::SYSCALL.call(Seccomp::Notify::Syscalls.number(:getppid), 0, 0, 0)
      writer.puts(value.positive? ? "continued" : "failed:#{Fiddle.last_error}")
    end
    expect(status).to be_success
    expect(result).to eq("continued")
  end

  it "reports supervisor death through the health pipe" do
    result, status = isolated_result do |writer|
      policy = Seccomp::Notify::Policy.new { notify :getppid }
      supervisor_pid = Seccomp::Notify.supervise_self(policy, supervisor: :fork)
      Process.kill("KILL", supervisor_pid)
      sleep(0.01) while Seccomp::Notify.supervisor_alive?
      writer.puts("dead")
    end
    expect(status).to be_success
    expect(result).to eq("dead")
  end

  it "honors a forced CONTINUE disable before installing the filter" do
    disabled = Seccomp::Notify.features.merge(continue: false)
    policy = Seccomp::Notify::Policy.new { notify :getppid }

    expect do
      Seccomp::Notify.supervise_self(policy, supervisor: :spawn, features: disabled)
    end.to raise_error(Seccomp::Notify::NotSupportedError, /CONTINUE/)
  end
end
