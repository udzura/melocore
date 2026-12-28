configure target_tgid: Process.pid

on_event :notices do |event|
  puts event.code
  exit
end

# Trigger the probe while the launcher polls without a report block.
Thread.new do
  loop do
    Process.getpgid(0)
    sleep 0.1
  end
end
