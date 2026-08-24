# frozen_string_literal: true

RSpec.describe Seccomp::Notify::Ioctl do
  let(:fixture) do
    architecture = Seccomp::Notify::Libc.architecture
    File.readlines(File.expand_path("../fixtures/kernel_constants_#{architecture}.txt", __dir__), chomp: true)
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
    expect([0, 0, 0, 0, 0, 0, *Array.new(6, 0)].pack(Seccomp::Notify::Structs::NOTIF_FORMAT).bytesize).to eq(80)
    expect([0, 0, 0, 0].pack(Seccomp::Notify::Structs::RESPONSE_FORMAT).bytesize).to eq(24)
    expect([0, 0, 0, 0, 0].pack(Seccomp::Notify::Structs::ADDFD_FORMAT).bytesize).to eq(24)
  end

  it "places seccomp_notif fields at the C offsets" do
    binary = [1, 2, 3, 4, 5, 6, *Array.new(6, 7)].pack(Seccomp::Notify::Structs::NOTIF_FORMAT)
    expect(binary.byteslice(fixture.fetch("off_notif_pid"), 4).unpack1("L<")).to eq(2)
    data = fixture.fetch("off_notif_data")
    expect(binary.byteslice(data, 4).unpack1("l<")).to eq(4)
    expect(binary.byteslice(data + fixture.fetch("off_data_args"), 8).unpack1("Q<")).to eq(7)
  end

  it "matches the architecture seccomp syscall number" do
    expect(Seccomp::Notify::Constants::SYS_SECCOMP.fetch(Seccomp::Notify::Libc.architecture)).to eq(fixture.fetch("SYS_seccomp"))
  end

  it "copies ioctl results through native memory", linux: true do
    allow(Seccomp::Notify::Libc::IOCTL).to receive(:call) do |_fd, _request, pointer|
      pointer[0, 4] = "done"
      0
    end
    buffer = "\0" * 4

    expect(Seccomp::Notify::Ioctl.call(double(fileno: 1), 2, buffer)).to eq(0)
    expect(buffer).to eq("done")
  end
end
