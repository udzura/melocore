require_relative "build/generated/records"

# The getpgid fixture emits three records of different sizes and one notice.
Records.run(target_tgid: Process.pid) do |bpf|
  sizes = []
  notices = []
  bpf.maps.events.open_ring_buffer { |bytes| sizes << bytes.bytesize }
  bpf.maps.notices.typed.open_ring_buffer { |event| notices << event.code }
  Process.getpgid(0)
  count = bpf.maps.ring_buffer_consume
  raise "unexpected records" unless sizes == [80, 4, 80] && notices == [-3]
  raise "wrong delivery count: #{count.inspect}" unless count == 4
  raise "expected empty rings" unless bpf.maps.ring_buffer_consume == 0
end
