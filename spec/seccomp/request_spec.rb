# frozen_string_literal: true

RSpec.describe Seccomp::Notify::Request do
  it "rejects a second response" do
    request = described_class.allocate
    request.instance_variable_set(:@responded, true)
    expect { request.allow! }.to raise_error(Seccomp::Notify::AlreadyRespondedError)
  end

  it "warns when continuing after a pointer read" do
    request = described_class.allocate
    request.instance_variable_set(:@features, {continue: true})
    request.instance_variable_set(:@pointer_read, true)
    allow(request).to receive(:respond!)
    expect { request.continue! }.to output(/TOCTOU/).to_stderr
  end

  it "allows an explicit unsafe continue without warning" do
    request = described_class.allocate
    request.instance_variable_set(:@features, {continue: true})
    request.instance_variable_set(:@pointer_read, true)
    allow(request).to receive(:respond!)
    expect { request.continue!(unsafe: true) }.not_to output.to_stderr
  end

  it "rejects invalid response errno values before issuing ioctl" do
    request = described_class.allocate
    request.instance_variable_set(:@responded, false)
    expect { request.error!(0) }.to raise_error(ArgumentError)
    expect { request.error!(4096) }.to raise_error(ArgumentError)
    expect { request.error!(Object) }.to raise_error(ArgumentError)
  end

  it "rejects invalid successful return values before issuing ioctl" do
    request = described_class.allocate
    request.instance_variable_set(:@responded, false)

    [-1, -4095, "0", -(1 << 63) - 1, 1 << 63].each do |value|
      expect { request.allow!(value) }.to raise_error(ArgumentError)
    end
  end

  it "rejects unavailable continuation and invalid ADDFD options before ioctl" do
    request = described_class.allocate
    request.instance_variable_set(:@responded, false)
    request.instance_variable_set(:@features, {continue: false, addfd: true, addfd_send: false})
    expect { request.continue! }.to raise_error(Seccomp::Notify::NotSupportedError)
    expect { request.add_fd!(nil, flags: Seccomp::Notify::Constants::SECCOMP_ADDFD_FLAG_SEND) }.to raise_error(ArgumentError)
    expect { request.add_fd!(nil, newfd: 3) }.to raise_error(ArgumentError)
    expect { request.add_fd!(nil, newfd_flags: -1) }.to raise_error(ArgumentError)
    expect { request.add_fd!(nil, flags: "setfd") }.to raise_error(ArgumentError)
  end

  it "kills the thread group containing the issuing thread" do
    request = described_class.allocate
    request.instance_variable_set(:@responded, false)
    request.instance_variable_set(:@tid, 123)
    allow(File).to receive(:read).with("/proc/123/status").and_return("Name:\truby\nTgid:\t42\n")
    allow(Seccomp::Notify::Libc).to receive(:tgkill)
    allow(request).to receive(:error!)

    request.kill!

    expect(Seccomp::Notify::Libc).to have_received(:tgkill).with(42, 123, Signal.list.fetch("KILL"))
    expect(request).to have_received(:error!)
  end
end
