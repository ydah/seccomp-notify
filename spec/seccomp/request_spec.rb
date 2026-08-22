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
end
