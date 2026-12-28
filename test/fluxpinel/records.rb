configure target_tgid: Process.pid

notices = []
on_event :notices do |event|
  raise "wrong event type" unless event.is_a?(Records::Notice)
  notices << event.code
end

# The getpgid fixture emits three records of different sizes and one notice.
report do |bpf|
  sizes = []
  bpf.maps.events.open_ring_buffer { |bytes| sizes << bytes.bytesize }
  Process.getpgid(0)
  count = bpf.maps.ring_buffer_consume
  raise "unexpected records" unless sizes == [80, 4, 80] && notices == [-3]
  raise "wrong delivery count: #{count.inspect}" unless count == 4
  raise "expected empty rings" unless bpf.maps.ring_buffer_consume == 0
end
