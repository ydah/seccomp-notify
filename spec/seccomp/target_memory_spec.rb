# frozen_string_literal: true

RSpec.describe Seccomp::Notify::TargetMemory do
  it "reads before validating the notification" do
    events = []
    file = instance_double(File)
    request = instance_double(Seccomp::Notify::Request, tid: 123)
    allow(File).to receive(:open).with("/proc/123/mem", File::RDONLY).and_return(file)
    allow(file).to receive(:pread) { events << :read; "abc" }
    allow(request).to receive(:valid?) { events << :validate; true }
    allow(request).to receive(:mark_pointer_read!)

    expect(described_class.new(nil, request).read(10, 3)).to eq("abc")
    expect(events).to eq(%i[read validate])
  end

  it "normalizes reads beyond target memory" do
    file = instance_double(File)
    request = instance_double(Seccomp::Notify::Request, tid: 123)
    allow(File).to receive(:open).with("/proc/123/mem", File::RDONLY).and_return(file)
    allow(file).to receive(:pread).and_raise(EOFError)

    expect { described_class.new(nil, request).read(10, 3) }
      .to raise_error(Seccomp::Notify::MemoryReadError)
  end

  it "decodes IPv4 and Unix socket addresses" do
    memory = described_class.allocate
    ipv4 = [Socket::AF_INET].pack("S<") + [443].pack("n") + [127, 0, 0, 1].pack("C4") + ("\0" * 8)
    allow(memory).to receive(:read).and_return(ipv4, [Socket::AF_UNIX].pack("S<") + "/tmp/demo.sock\0")

    inet = memory.read_sockaddr(0, ipv4.bytesize)
    expect([inet.ip_address, inet.ip_port]).to eq(["127.0.0.1", 443])
    expect(inet.socktype).to eq(0)
    expect(memory.read_sockaddr(0, 17).unix_path).to eq("/tmp/demo.sock")
  end

  it "rejects unknown socket families" do
    memory = described_class.allocate
    allow(memory).to receive(:read).and_return([65_535].pack("S<"))
    expect { memory.read_sockaddr(0, 2) }.to raise_error(Seccomp::Notify::MemoryReadError, /family/)
  end

  it "rejects oversized socket addresses before reading target memory" do
    memory = described_class.allocate

    expect { memory.read_sockaddr(1, 129) }
      .to raise_error(Seccomp::Notify::MemoryReadError, /longer than sockaddr_storage/)
  end

  it "preserves abstract Unix socket names" do
    memory = described_class.allocate
    bytes = [Socket::AF_UNIX].pack("S<") + "\0demo\0\0"
    allow(memory).to receive(:read).and_return(bytes)
    expect(Addrinfo).to receive(:unix).with("\0demo\0\0").and_return(:address)

    expect(memory.read_sockaddr(0, bytes.bytesize)).to eq(:address)
  end

  it "preserves an IPv6 scope id" do
    memory = described_class.allocate
    bytes = [Socket::AF_INET6, 443, 0].pack("S<nN") + [0xfe80, 0, 0, 0, 0, 0, 0, 1].pack("n8") + [3].pack("L<")
    allow(memory).to receive(:read).and_return(bytes)

    expect(memory.read_sockaddr(0, bytes.bytesize).to_sockaddr.byteslice(24, 4).unpack1("L<")).to eq(3)
  end
end
