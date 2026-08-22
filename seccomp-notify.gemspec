# frozen_string_literal: true

require_relative "lib/seccomp/notify/version"

Gem::Specification.new do |spec|
  spec.name = "seccomp-notify"
  spec.version = Seccomp::Notify::VERSION
  spec.authors = ["Yudai Takada"]
  spec.email = ["t.yudai92@gmail.com"]

  spec.summary = "Pure Ruby bindings for Linux seccomp user notifications"
  spec.description = "Builds seccomp cBPF filters and supervises Linux syscalls through SECCOMP_RET_USER_NOTIF without native extensions."
  spec.homepage = "https://rubygems.org/gems/seccomp-notify"
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.1.0"
  spec.metadata["rubygems_mfa_required"] = "true"
  spec.metadata["homepage_uri"] = spec.homepage

  # Specify which files should be added to the gem when it is released.
  # The `git ls-files -z` loads the files in the RubyGem that have been added into git.
  gemspec = File.basename(__FILE__)
  spec.files = IO.popen(%w[git ls-files -z], chdir: __dir__, err: IO::NULL) do |ls|
    ls.readlines("\x0", chomp: true).reject do |f|
      (f == gemspec) ||
        f.start_with?(*%w[bin/ Gemfile .gitignore .rspec spec/ .github/])
    end
  end
  spec.bindir = "exe"
  spec.executables = spec.files.grep(%r{\Aexe/}) { |f| File.basename(f) }
  spec.require_paths = ["lib"]
  spec.add_dependency "fiddle"
end
