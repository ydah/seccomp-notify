# frozen_string_literal: true

RSpec.describe "seccomp user notification", linux: true do
  def openat(path)
    function = Fiddle::Function.new(Fiddle.dlopen(nil)["openat"],
                                    [Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP, Fiddle::TYPE_INT], Fiddle::TYPE_INT)
    fd = function.call(-100, path, 0)
    raise SystemCallError.new("openat", Fiddle.last_error) if fd.negative?

    io = IO.for_fd(fd)
    return io unless block_given?

    begin
      yield io
    ensure
      io.close
    end
  end

  it "returns a kernel errno from a supervisor handler" do
    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) do
      reader.close
      openat("/dev/null")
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
      openat("/dev/null")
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
      openat("/dev/null") { writer.write("opened") }
      writer.close
    end
    writer.close
    supervisor.on(:openat) { |request| request.continue! }
    expect(supervisor.run).to be_success
    expect(reader.read).to eq("opened")
  ensure
    reader&.close
  end

  it "reads the current address space after exec keeps the same pid" do
    policy = Seccomp::Notify::Policy.new { notify :execve, :openat }
    supervisor = Seccomp::Notify.spawn(policy) do
      exec(RbConfig.ruby, "-e", 'File.open("/dev/null") {}')
    end
    paths = []
    handler = lambda do |request|
      paths << request.read_string(request.args[request.syscall == :execve ? 0 : 1])
      request.continue!(unsafe: true)
    end
    supervisor.on(:execve, &handler)
    supervisor.on(:openat, &handler)

    expect(supervisor.run).to be_success
    expect(paths).to include("/dev/null")
  end

  it "injects a replacement fd when ADDFD is available" do
    skip "ADDFD unavailable" unless Seccomp::Notify.features[:addfd]

    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) do
      reader.close
      openat("/dev/urandom") { |file| writer.write(file.read(13)) }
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
      threads = Array.new(2) { Thread.new { openat("/dev/null") { writer.write("x") } } }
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
      openat("/dev/null")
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
    supervisor = Timeout.timeout(2) { Seccomp::Notify.spawn(policy) {} }
    supervisor.on(:close) { |request| request.continue! }
    supervisor.on(:exit_group) { |request| request.continue! }

    expect(Timeout.timeout(2) { supervisor.run }).to be_success
  end

  it "notifies sendmsg without intercepting the listener transfer" do
    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :sendmsg }) do
      reader.close
      Array.new(16) { UDPSocket.new }.each do |socket|
        socket.sendmsg("x", 0, Socket.sockaddr_in(53, "192.0.2.1"))
        writer.write("sent\n")
      rescue Errno::EACCES
        writer.write("denied\n")
      end
    ensure
      writer.close
    end
    writer.close
    supervisor.on(:sendmsg) { |request| request.error!(Errno::EACCES) }

    expect(Timeout.timeout(2) { supervisor.run }).to be_success
    expect(reader.readlines).to eq(["denied\n"] * 16)
  ensure
    reader&.close
  end

  it "uses the two-step ADDFD fallback" do
    reader, writer = IO.pipe
    fallback_features = Seccomp::Notify.features.merge(addfd_send: false)
    supervisor = Seccomp::Notify.spawn(
      Seccomp::Notify::Policy.new { notify :openat },
      features: fallback_features
    ) do
      reader.close
      openat("/dev/urandom") { |file| writer.write(file.read(13)) }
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
      openat("/dev/null")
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
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) { openat("/dev/null") }
    supervisor.on(:openat) do |request|
      Process.kill("KILL", request.tid)
      sleep(0.01)
      request.error!
    end
    status = supervisor.run
    expect(status).to be_signaled
    expect(status.termsig).to eq(Signal.list.fetch("KILL"))
  end

  it "kills the process when a non-leader thread triggers the notification" do
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) do
      Thread.new { openat("/dev/null") }.join
    end
    issuing_tid = nil
    supervisor.on(:openat) { |request| issuing_tid = request.tid; request.kill! }

    status = Timeout.timeout(3) { supervisor.run }
    expect(issuing_tid).not_to eq(supervisor.target_pid)
    expect(status).to be_signaled
    expect(status.termsig).to eq(Signal.list.fetch("KILL"))
  end

  it "handles target death between non-atomic ADDFD and its response" do
    skip "ADDFD unavailable" unless Seccomp::Notify.features[:addfd]

    fallback_features = Seccomp::Notify.features.merge(addfd_send: false)
    supervisor = Seccomp::Notify.spawn(
      Seccomp::Notify::Policy.new { notify :openat },
      features: fallback_features
    ) { openat("/dev/urandom") }
    allow(Seccomp::Notify::Ioctl).to receive(:call).and_wrap_original do |original, io, command, buffer|
      result = original.call(io, command, buffer)
      Process.kill("KILL", supervisor.target_pid) if command == Seccomp::Notify::Ioctl::NOTIF_ADDFD
      result
    end
    fixture = File.expand_path("../fixtures/urandom.bin", __dir__)
    supervisor.on(:openat) { |request| File.open(fixture) { |file| request.add_fd!(file) } }

    expect(Timeout.timeout(3) { supervisor.run }).to be_signaled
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

  it "does not block the Ruby VM when the last filter user exits after a notification" do
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :getpid }, concurrency: 2) do
      Process.pid
    end
    supervisor.on(:getpid) { |request| request.allow!(123) }

    expect(Timeout.timeout(2) { supervisor.run }).to be_success
  ensure
    if supervisor&.target_pid
      Process.kill("KILL", supervisor.target_pid) rescue nil
      Process.waitpid(supervisor.target_pid) rescue nil
    end
  end

  it "keeps supervising descendants after the direct child exits" do
    reader, writer = IO.pipe
    supervisor = Seccomp::Notify.spawn(Seccomp::Notify::Policy.new { notify :openat }) do
      reader.close
      fork do
        sleep(0.1)
        openat("/dev/null")
        writer.write("opened")
      rescue Errno::EACCES
        writer.write("denied")
      ensure
        writer.close
      end
      writer.close
    end
    writer.close
    supervisor.on(:openat) { |request| request.error!(Errno::EACCES) }

    expect(Timeout.timeout(3) { supervisor.run }).to be_success
    expect(reader.read).to eq("denied")
  ensure
    reader&.close
  end
end
