# frozen_string_literal: true

RSpec.describe Seccomp::Notify::FdPassing do
  it "passes an fd between processes over a Unix socket" do
    left, right = UNIXSocket.pair
    pid = fork do
      right.close
      File.open(__FILE__) { |source| described_class.send_fd(left, source) }
      exit! 0
    end
    left.close
    received = described_class.recv_fd(right)
    expect(received.read(20)).to eq(File.binread(__FILE__, 20))
    received.close
    expect(Process.waitpid2(pid).last).to be_success
  ensure
    left&.close unless left&.closed?
    right&.close unless right&.closed?
  end

  it "rejects messages without an fd" do
    left, right = UNIXSocket.pair
    left.write("x")
    expect { described_class.recv_fd(right) }.to raise_error(EOFError, /file descriptor/)
  ensure
    left&.close unless left&.closed?
    right&.close unless right&.closed?
  end
end
