require_relative "../melocore"
require_relative "sections"

module MelocoreTcx
  ffi_lib "bpf"
  ffi_func :if_nametoindex, [:str], :uint32
  ffi_func :bpf_program__attach_tcx, [:ptr, :int, :ptr], :ptr
end

class MelocoreTcxSession < MelocoreSession
  def attach!(interface:)
    raise ArgumentError, "expected an interface name" unless interface.is_a?(String) && !interface.empty? && !interface.include?("\0")
    ifindex = MelocoreTcx.if_nametoindex(interface)
    raise ArgumentError, "unknown network interface #{interface.inspect}" if ifindex.zero?
    attach_programs do |program|
      if MelocoreSections.tcx?(Melocore.bpf_program__section_name(program))
        MelocoreTcx.bpf_program__attach_tcx(program, ifindex, nil)
      else
        Melocore.bpf_program__attach(program)
      end
    end
  end
end
