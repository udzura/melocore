require_relative "../generated/exec_count"

ExecCount.open do |bpf|
  bpf.rodata.parent_tgid = Process.pid
  bpf.load!
  map = bpf.maps.exec_count
  map[0] = 0xffffffffffffffff
  raise "u64 round trip failed" unless map[0] == 0xffffffffffffffff
  map[0] = 10
  bpf.attach!
  # The shell is a direct child. Both true processes are grandchildren.
  system("/bin/sh", "-c", "/usr/bin/true; /usr/bin/true; exit 0")
  raise "unexpected filtered count" unless map[0] == 11
  bpf.close
  bpf.close
  begin
    map[0]
    raise "stale map accepted"
  rescue RuntimeError => e
    raise unless e.message.include?("requires a loaded object")
  end
end

before = Dir.children("/proc/self/fd").size
3.times do
  begin
    ExecCount.run(parent_tgid: Process.pid) do |bpf|
      raise "test block"
    end
  rescue RuntimeError => e
    raise unless e.message == "test block"
  end
end
raise "BPF file descriptor leak" unless Dir.children("/proc/self/fd").size == before
puts "ok"
