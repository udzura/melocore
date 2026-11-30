require_relative "../generated/dns_queries"
require_relative "../dns_question"

abort "Usage: dns_queries INTERFACE" unless ARGV.size == 1
$stdout.sync = true
DnsQueries.run(interface: ARGV[0]) do |bpf|
  warn "Observing outgoing UDP/53 queries on #{ARGV[0]}"
  bpf.maps.events.each_record do |record|
    line = DnsQuestion.format_record(record)
    puts line unless line.nil?
  end
end
