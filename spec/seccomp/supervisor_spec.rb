# frozen_string_literal: true

RSpec.describe Seccomp::Notify::Supervisor do
  it "rejects invalid options before starting workers" do
    expect { described_class.validate_options!(concurrency: 0) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(concurrency: 1.5) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(timeout: 0) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(timeout: Float::INFINITY) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(poll_interval: "fast") }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(features: nil) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(default_errno: 0) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(default_errno: Object) }.to raise_error(ArgumentError)
    expect { described_class.validate_options!(unknown: true) }.to raise_error(ArgumentError)
  end

  it "does not probe a reused pid after its child was reaped elsewhere" do
    supervisor = described_class.allocate
    supervisor.instance_variable_set(:@target_pid, 123)
    supervisor.instance_variable_set(:@target_child, true)
    supervisor.instance_variable_set(:@state_mutex, Mutex.new)
    supervisor.instance_variable_set(:@stop, false)
    allow(Process).to receive(:waitpid2).and_raise(Errno::ECHILD)
    expect(Process).not_to receive(:kill)

    expect(supervisor.send(:wait_for_target)).to be_nil
  end

  it "recognizes a non-child target that is waiting to be reaped" do
    supervisor = described_class.allocate
    supervisor.instance_variable_set(:@target_pid, 123)
    allow(File).to receive(:read).with("/proc/123/stat").and_return("123 (ruby worker) Z 1 2 3")

    expect(supervisor.send(:target_zombie?)).to be(true)
  end

  it "honors a forced WAIT_KILLABLE_RECV disable", linux: true do
    features = Seccomp::Notify.features.merge(wait_killable_recv: false)
    policy = Seccomp::Notify::Policy.new
    allow(Seccomp::Notify).to receive(:features).and_return(features.merge(wait_killable_recv: true))

    _program, flags = Seccomp::Notify.send(:prepare_supervision, policy, {features:})

    expect(flags & Seccomp::Notify::Constants::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV).to be_zero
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
