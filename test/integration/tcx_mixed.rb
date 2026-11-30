require_relative "generated/tcx_mixed"

module LibC
  ffi_func :getpgid, [:int], :int
end

before = Dir.children("/proc/self/fd").size
TcxMixed.run(attach_interface: "lo", interface: Process.pid) do |bpf|
  prior = bpf.maps.calls[0]
  LibC.getpgid(0)
  raise "tracepoint did not run alongside TCX" unless bpf.maps.calls[0] == prior + 1
end
raise "mixed session leaked descriptors" unless Dir.children("/proc/self/fd").size == before
