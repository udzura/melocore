require_relative "../generated/exec_count"

ExecCount.run(parent_tgid: Process.pid) do |bpf|
  system("/usr/bin/true")
  puts bpf.maps.exec_count[0]
end
