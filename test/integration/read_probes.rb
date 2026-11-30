require_relative "generated/read_probes"

module LibC
  ffi_func :read, [:int, :ptr, :size_t], :long
end

File.open("/dev/zero", "r") do |file|
  ReadProbes.run(target_tgid: Process.pid) do |bpf|
    # libbpf itself can issue reads while the links are being attached.
    hits = bpf.maps.hits
    before_entry = hits[0]
    before_return = hits[1]
    byte = IO::Buffer.new(1)
    3.times do
      raise "read failed" unless LibC.read(file.fileno, byte, 1) == 1
    end
    entries = hits[0] - before_entry
    returns = hits[1] - before_return
    puts "vfs_read: entries=#{entries} returns=#{returns}"
    raise "expected 3 hits for each probe" unless entries == 3 && returns == 3
  end
end
