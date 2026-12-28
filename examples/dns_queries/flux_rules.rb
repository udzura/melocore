require_relative "dns_question"

configure interface: ENV.fetch("INTERFACE", "lo")
$stdout.sync = true

on_event :events do |event|
  next unless event.version == 4
  line = DnsQuestion.format_record(event)
  puts line if line
end
