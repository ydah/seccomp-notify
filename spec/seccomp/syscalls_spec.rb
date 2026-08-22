# frozen_string_literal: true

RSpec.describe Seccomp::Notify::Syscalls do
  it "keeps one canonical name for every architecture syscall number" do
    described_class::TABLES.each_value do |table|
      expect(table.values.uniq.length).to eq(table.length)
    end

    expect(described_class.name(25, :aarch64)).to eq(:fcntl)
    expect(described_class.name(43, :aarch64)).to eq(:statfs)
    expect(described_class.name(79, :aarch64)).to eq(:newfstatat)
    expect(described_class::AARCH64).not_to have_key(:clock_gettime64)
  end
end
