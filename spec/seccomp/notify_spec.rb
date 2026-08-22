# frozen_string_literal: true

RSpec.describe Seccomp::Notify do
  it "has a version number" do
    expect(Seccomp::Notify::VERSION).not_to be nil
  end

  it "rejects loading on non-Linux systems" do
    skip "Linux host" if RUBY_PLATFORM.include?("linux")
    command = [RbConfig.ruby, "-Ilib", "-e", 'require "seccomp/notify"']
    _output, status = Open3.capture2e(*command)
    expect(status).not_to be_success
  end
end
