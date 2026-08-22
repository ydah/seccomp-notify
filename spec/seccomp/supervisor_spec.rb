# frozen_string_literal: true

RSpec.describe Seccomp::Notify::Supervisor do
  it "rejects invalid options before starting workers" do
    expect { described_class.validate_options!(concurrency: 0) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(concurrency: 1.5) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(timeout: 0) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(timeout: Float::INFINITY) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(poll_interval: "fast") }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(default_errno: 0) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(default_errno: Object) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(unknown: true) }.to raise_error(ArgumentError)
  end

  it "requires callback blocks" do
    supervisor = described_class.allocate
    expect { supervisor.on(:openat) }.to raise_error(ArgumentError)
    expect { supervisor.on_unknown }.to raise_error(ArgumentError)
    expect { supervisor.on_error }.to raise_error(ArgumentError)
  end

  it "rejects kernel structure sizes that do not match its layouts" do
    allow(Seccomp::Notify).to receive(:notif_sizes).and_return(notif: 88, resp: 24, data: 64)
    expect do
      described_class.new(instance_double(IO), features: {})
    end.to raise_error(Seccomp::Notify::NotSupportedError, /sizes/)
  end
end
