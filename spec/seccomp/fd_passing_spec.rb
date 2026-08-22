# frozen_string_literal: true

RSpec.describe Seccomp::Notify::FdPassing do
  it "passes an fd over a Unix socket" do
    left, right = UNIXSocket.pair
    File.open(__FILE__) do |source|
      described_class.send_fd(left, source)
      received = described_class.recv_fd(right)
      expect(received.read(20)).to eq(File.binread(__FILE__, 20))
      received.close
    end
  ensure
    left&.close
    right&.close
  end
end
