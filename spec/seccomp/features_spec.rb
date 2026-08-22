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
end
