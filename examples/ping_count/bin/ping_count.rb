require_relative "../generated/ping_count"

abort "Usage: ping_count INTERFACE [SECONDS]" unless ARGV.size.between?(1, 2)
seconds = Integer(ARGV.fetch(1, "5"))
abort "SECONDS must be positive" unless seconds.positive?
PingCount.run(interface: ARGV[0]) do |bpf|
  warn "Counting incoming echo requests and replies on #{ARGV[0]} for #{seconds}s"
  sleep seconds
  puts "requests=#{bpf.maps.echoes[0]} replies=#{bpf.maps.echoes[1]}"
end
