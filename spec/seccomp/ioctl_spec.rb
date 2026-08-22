# frozen_string_literal: true

RSpec.describe Seccomp::Notify::Ioctl do
  let(:fixture) do
    File.readlines(File.expand_path("../fixtures/kernel_constants_x86_64.txt", __dir__), chomp: true)
      .to_h { |line| key, value = line.split("="); [key, Integer(value)] }
  end

  it "matches Linux ioctl constants" do
    expect(described_class::NOTIF_RECV).to eq(fixture.fetch("NOTIF_RECV"))
    expect(described_class::NOTIF_SEND).to eq(fixture.fetch("NOTIF_SEND"))
    expect(described_class::NOTIF_ID_VALID).to eq(fixture.fetch("ID_VALID"))
    expect(described_class::NOTIF_ADDFD).to eq(fixture.fetch("ADDFD"))
  end

  it "matches the C structure sizes" do
    expect(Seccomp::Notify::Structs::NOTIF_SIZE).to eq(fixture.fetch("sizeof_notif"))
    expect(Seccomp::Notify::Structs::RESPONSE_SIZE).to eq(fixture.fetch("sizeof_resp"))
    expect(Seccomp::Notify::Structs::ADDFD_SIZE).to eq(fixture.fetch("sizeof_addfd"))
  end
end
