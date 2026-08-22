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
    supervisor.on(:openat) { |request| request.error!(Errno::EACCES) }
    expect(supervisor.run).to be_success
    expect(reader.read).to eq("denied")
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
end
