# frozen_string_literal: true

module Seccomp
  module Notify
    module Structs
      NOTIF_FORMAT = "Q<L<L<l<L<Q<Q<6"
      RESPONSE_FORMAT = "Q<q<l<L<"
      ADDFD_FORMAT = "Q<L<L<L<L<"
      SIZES_FORMAT = "S<S<S<"
      INSTRUCTION_FORMAT = "S<CCL<"
      PROGRAM_FORMAT = "S<x6J<"

      NOTIF_SIZE = 80
      RESPONSE_SIZE = 24
      ADDFD_SIZE = 24
      SIZES_SIZE = 6
      INSTRUCTION_SIZE = 8
      PROGRAM_SIZE = 16
    end
  end
end
