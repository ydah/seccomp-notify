# frozen_string_literal: true

RSpec.describe Seccomp::Notify::Features, linux: true do
  it "keeps forced feature overrides internally consistent" do
    allow(described_class).to receive(:supported?).and_return(true)
    allow(described_class).to receive(:probe_response).and_return(true)
    allow(described_class).to receive(:probe_addfd).and_return(true)
    allow(described_class).to receive(:probe_install).and_return(true)
    previous = ENV["SECCOMP_NOTIFY_DISABLE_FEATURES"]
    ENV["SECCOMP_NOTIFY_DISABLE_FEATURES"] = "addfd,continue,unknown"

    expect(described_class.detect).to eq(
      user_notif: true,
      continue: false,
      addfd: false,
      addfd_send: false,
      wait_killable_recv: true
    )
  ensure
    ENV["SECCOMP_NOTIFY_DISABLE_FEATURES"] = previous
  end

  it "terminates an installation probe that times out while exiting" do
    parent = double(close: nil, closed?: false)
    child = double(close: nil)
    listener = double(close: nil)
    allow(UNIXSocket).to receive(:pair).and_return([parent, child])
    allow(described_class).to receive(:fork).and_return(123)
    allow(Seccomp::Notify::FdPassing).to receive(:recv_fd).and_return(listener)
    allow(described_class).to receive(:wait_for_probe).and_raise(Timeout::Error)
    expect(described_class).to receive(:terminate_probe).with(123)

    expect(described_class.send(:probe_install, 0)).to be(false)
  end
end
