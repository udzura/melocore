require_relative "../generated/read_bytes"

module LibC
  ffi_func :read, [:int, :ptr, :size_t], :long
end

# Reading from a pipe with three bytes and a closed writer gives a short read
# followed by EOF. Reading a write-only file exercises a negative return.
reader, writer = IO.pipe
writer.write("abc")
writer.close
File.open("/dev/null", "w") do |write_only|
  ReadBytes.run(target_tgid: Process.pid) do |bpf|
    totals = bpf.maps.totals
    requested = totals[0]
    returned = totals[1]
    errors = totals[2]
    buf = IO::Buffer.new(8)
    raise "expected short read" unless LibC.read(reader.fileno, buf, 8) == 3
    raise "expected EOF" unless LibC.read(reader.fileno, buf, 5) == 0
    raise "expected failed read" unless LibC.read(write_only.fileno, buf, 7) == -1
    requested = totals[0] - requested
    returned = totals[1] - returned
    errors = totals[2] - errors
    puts "vfs_read: requested=#{requested} returned=#{returned} errors=#{errors}"
    raise "incorrect trampoline metrics" unless requested == 20 && returned == 3 && errors == 1
  end
end
reader.close
