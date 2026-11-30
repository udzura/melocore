require_relative "../generated/read_bytes"

abort "Usage: read_bytes PID" unless ARGV.size == 1 && ARGV[0].match?(/\A[0-9]+\z/)
pid = ARGV[0].to_i
abort "PID must be positive" unless pid > 0

ReadBytes.run(target_tgid: pid) do |bpf|
  warn "Observing vfs_read for PID #{pid} for 5s..."
  sleep 5
  totals = bpf.maps.totals
  puts "requested=#{totals[0]} returned=#{totals[1]} errors=#{totals[2]}"
end
