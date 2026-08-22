# frozen_string_literal: true

RSpec.describe "seccomp user notification", linux: true do
  it "returns a kernel errno from a supervisor handler" do
    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) do
      reader.close
      File.open("/dev/null")
      writer.write("opened")
    rescue Errno::EACCES
      writer.write("denied")
    ensure
      writer.close
    end
    writer.close
    path = nil
    supervisor.on(:openat) { |request| path = request.read_string(request.args[1]); request.error!(Errno::EACCES) }
    expect(supervisor.run).to be_success
    expect(reader.read).to eq("denied")
    expect(path).to eq("/dev/null")
  ensure
    reader&.close
  end

  it "returns the default errno when a handler raises" do
    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) do
      reader.close
      File.open("/dev/null")
      writer.write("opened")
    rescue Errno::EPERM
      writer.write("denied")
    ensure
      writer.close
    end
    writer.close
    errors = []
    supervisor.on(:openat) { raise "handler failure" }
    supervisor.on_error { |error, _request| errors << error.message }
    expect(supervisor.run).to be_success
    expect(reader.read).to eq("denied")
    expect(errors).to eq(["handler failure"])
  ensure
    reader&.close
  end

  it "continues the original syscall" do
    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) do
      reader.close
      File.open("/dev/null") { writer.write("opened") }
      writer.close
    end
    writer.close
    supervisor.on(:openat) { |request| request.continue! }
    expect(supervisor.run).to be_success
    expect(reader.read).to eq("opened")
  ensure
    reader&.close
  end

  it "injects a replacement fd when ADDFD is available" do
    skip "ADDFD unavailable" unless Seccomp::Notify.features[:addfd]

    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) do
      reader.close
      File.open("/dev/urandom") { |file| writer.write(file.read(13)) }
      writer.close
    end
    writer.close
    fixture = File.expand_path("../fixtures/urandom.bin", __dir__)
    supervisor.on(:openat) do |request|
      path = request.read_string(request.args[1])
      path == "/dev/urandom" ? File.open(fixture) { |file| request.add_fd!(file) } : request.continue!(unsafe: true)
    end
    expect(supervisor.run).to be_success
    expect(reader.read).to eq("fixed-random\n")
  ensure
    reader&.close
  end

  it "runs handlers concurrently without racing notification receives" do
    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }, concurrency: 2) do
      reader.close
      threads = Array.new(2) { Thread.new { File.open("/dev/null") { writer.write("x") } } }
      threads.each(&:join)
      writer.close
    end
    writer.close
    lock = Mutex.new
    active = maximum = 0
    supervisor.on(:openat) do |request|
      lock.synchronize { active += 1; maximum = [maximum, active].max }
      sleep(0.1)
      request.continue!
      lock.synchronize { active -= 1 }
    end
    expect(Timeout.timeout(10) { supervisor.run }).to be_success
    expect(reader.read).to eq("xx")
    expect(maximum).to eq(2)
  ensure
    reader&.close
  end

  it "returns the default errno after a handler timeout" do
    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }, timeout: 0.05) do
      reader.close
      File.open("/dev/null")
      writer.write("opened")
    rescue Errno::EPERM
      writer.write("timed-out")
    ensure
      writer.close
    end
    writer.close
    errors = []
    supervisor.on(:openat) { sleep(1) }
    supervisor.on_error { |error, _request| errors << error.class }
    expect(supervisor.run).to be_success
    expect(reader.read).to eq("timed-out")
    expect(errors).to eq([Timeout::Error])
  ensure
    reader&.close
  end

  it "validates supervisor options before forking the target" do
    reader, writer = IO.pipe
    expect do
      Seccomp::Notify.spawn(Seccomp::Notify::Policy.new, concurrency: 0) { writer.write("ran") }
    end.to raise_error(ArgumentError)
    writer.close
    expect(reader.read).to be_empty
  ensure
    reader&.close
  end

  it "transfers the listener under a restrictive default policy" do
    policy = Seccomp::Notify::Policy.new(default: :errno) { notify :close, :exit_group }
    supervisor = Timeout.timeout(2) { Seccomp::Notify.spawn(policy, recv_timeout: 1) {} }
    supervisor.on(:close) { |request| request.continue! }
    supervisor.on(:exit_group) { |request| request.continue! }

    expect(Timeout.timeout(2) { supervisor.run }).to be_success
  end

  it "uses the two-step ADDFD fallback" do
    reader, writer = IO.pipe
    fallback_features = Seccomp::Notify.features.merge(addfd_send: false)
    supervisor = Seccomp::Notify.spawn(
      Seccomp::Notify::Policy.new { notify :openat },
      features: fallback_features
    ) do
      reader.close
      File.open("/dev/urandom") { |file| writer.write(file.read(13)) }
      writer.close
    end
    writer.close
    fixture = File.expand_path("../fixtures/urandom.bin", __dir__)
    supervisor.on(:openat) { |request| File.open(fixture) { |file| request.add_fd!(file) } }
    expect(supervisor.run).to be_success
    expect(reader.read).to eq("fixed-random\n")
  ensure
    reader&.close
  end

  it "does not strand the target when the error callback also raises" do
    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) do
      reader.close
      File.open("/dev/null")
      writer.write("opened")
    rescue Errno::EPERM
      writer.write("denied")
    ensure
      writer.close
    end
    writer.close
    supervisor.on(:openat) { raise "handler failed" }
    supervisor.on_error { raise "error callback failed" }
    expect { expect(supervisor.run).to be_success }.to output(/error callback failed/).to_stderr
    expect(reader.read).to eq("denied")
  ensure
    reader&.close
  end

  it "handles a target dying before its response" do
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) { File.open("/dev/null") }
    supervisor.on(:openat) do |request|
      Process.kill("KILL", request.tid)
      sleep(0.01)
      request.error!
    end
    status = supervisor.run
    expect(status).to be_signaled
    expect(status.termsig).to eq(Signal.list.fetch("KILL"))
  end

  it "stops promptly even while the target is still running" do
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new) { sleep(30) }
    runner = Thread.new { supervisor.run }
    sleep(0.05)
    supervisor.stop
    expect(Timeout.timeout(2) { runner.value }).to be_nil
  ensure
    if supervisor&.target_pid
      Process.kill("KILL", supervisor.target_pid) rescue nil
      Process.waitpid(supervisor.target_pid) rescue nil
    end
  end

  it "stops when a listener has no remaining filter users" do
    parent, child = UNIXSocket.pair
    pid = fork do
      parent.close
      listener = Seccomp::Notify::Filter.install!(
        Seccomp::Notify::BPF::Builder.new(Seccomp::Notify::Policy.new { notify :openat }).build
      )
      Seccomp::Notify::FdPassing.send_fd(child, listener)
      exit! 0
    end
    child.close
    listener = Seccomp::Notify::FdPassing.recv_fd(parent)
    Process.waitpid(pid)

    expect(Timeout.timeout(2) { Seccomp::Notify::Supervisor.new(listener).run }).to be_nil
  ensure
    parent&.close
    child&.close
    listener&.close unless listener&.closed?
    Process.kill("KILL", pid) rescue nil
    Process.waitpid(pid) rescue nil
  end
end
