require_relative "generated/ring_events"

module LibC
  ffi_func :getsid, [:int], :int
  ffi_func :getpgid, [:int], :int
end

def emit
  raise "getpgid failed" if LibC.getpgid(0) < 0
end

def assert_binary_string(record)
  raise "expected a String" unless record.is_a?(String)
  raise "expected ASCII-8BIT, got #{record.encoding}" unless record.encoding == Encoding::BINARY
end

RingEvents.open do |bpf|
  begin
    bpf.maps.events.open_ring_buffer { |record| raise "unexpected event" }
    raise "registration before load succeeded"
  rescue Melocore::StateError
  end
  begin
    bpf.maps.events.poll(timeout_ms: 0) { raise "unexpected record" }
    raise "poll before load succeeded"
  rescue Melocore::StateError
  end
end

RingEvents.run(target_tgid: Process.pid) do |bpf|
  events = bpf.maps.events
  empty = events.poll(timeout_ms: 10) { raise "unexpected record" }
  raise "expected timeout" unless empty == 0

  2.times { emit }
  begin
    events.poll(timeout_ms: 0)
    raise "poll without a block succeeded"
  rescue ArgumentError
  end
  records = []
  count = events.poll(timeout_ms: 0) do |bytes|
    assert_binary_string(bytes)
    records << bytes
  end
  expected = ["\x00\xff\x01\x00".b, "\x02\x00".b]
  raise "unexpected records #{records.inspect}" unless count == 4 && records == expected * 2

  emit
  events.each_record do |bytes|
    assert_binary_string(bytes)
    raise "unexpected first record" unless bytes == expected[0]
    break
  end
  remaining = []
  count = bpf.maps.events.poll { |bytes| remaining << bytes }
  raise "lost remaining record" unless count == 1 && remaining == [expected[1]]
  raise "expected empty ring" unless events.poll(timeout_ms: 0) { raise "duplicate" } == 0

  producer = Thread.new do
    sleep 0.05
    emit
  end
  received = []
  count = events.poll(timeout_ms: 2000) { |bytes| received << bytes }
  producer.join
  raise "poll missed wakeup" if count.zero?
  events.poll(timeout_ms: 0) { |bytes| received << bytes }
  raise "unexpected wakeup records" unless received == expected

  emit
  begin
    events.poll { raise "handler failed" }
  rescue RuntimeError => e
    raise unless e.message == "handler failed"
  end
  remaining = []
  events.poll(timeout_ms: 0) { |bytes| remaining << bytes }
  raise "lost record after handler raised" unless remaining == [expected[1]]

  bpf.close
  raise "record contents changed after close" unless records == expected * 2
  records[0].setbyte(0, 42)
  raise "records share mutable storage" unless records[2] == expected[0]
  begin
    events.poll(timeout_ms: 0) { raise "unexpected record" }
    raise "poll after close succeeded"
  rescue Melocore::StateError
  end
  puts "ring buffer: timeout, wakeup, binary records, early break and lifecycle passed"
end

RingEvents.run(target_tgid: Process.pid) do |bpf|
  maps = bpf.maps
  maps.map_ring_buffer_consume[0] = 7
  raise "map accessor collision" unless maps.map_ring_buffer_consume[0] == 7
  begin
    maps.ring_buffer_poll(-2)
    raise "invalid timeout accepted"
  rescue ArgumentError
  end
  begin
    maps.ring_buffer_consume
    raise "expected a registration error"
  rescue Melocore::StateError
  end
  queries = []
  notices = []
  bpf.maps.events.open_ring_buffer { |bytes| queries << bytes }
  raise "expected timeout" unless maps.ring_buffer_poll(10) == 0

  producer = Thread.new do
    sleep 0.05
    bpf.maps.notices.open_ring_buffer { |bytes| notices << bytes }
    LibC.getsid(0)
  end
  raise "second ring failed to wake poll" unless maps.ring_buffer_poll(2000) == 1
  producer.join
  raise "callback routing failed" unless queries.empty? && notices == ["\x00*".b]

  emit
  LibC.getsid(0)
  raise "expected both rings" unless bpf.maps.ring_buffer_consume == 3
  raise "unexpected payloads" unless queries == ["\x00\xff\x01\x00".b, "\x02\x00".b] && notices.size == 2
  raise "duplicate delivery" unless maps.ring_buffer_poll(0) == 0

  maps.events.open_ring_buffer { |bytes| raise "handler failed" }
  emit
  begin
    maps.ring_buffer_poll
    raise "handler did not run"
  rescue RuntimeError => e
    raise unless e.message == "handler failed"
  end
  maps.events.open_ring_buffer { |bytes| queries << bytes }
  raise "lost remaining record" unless maps.ring_buffer_consume == 1 && queries.last == "\x02\x00".b

  bpf.close
  begin
    maps.ring_buffer_poll(0)
    raise "poll after close succeeded"
  rescue Melocore::StateError
  end
  puts "maps: multi-ring wakeup, routing, consumption and handler exceptions passed"
end

before = Dir.children("/proc/self/fd").size
RingEvents.run(target_tgid: Process.pid) do |bpf|
  maps = bpf.maps
  maps.events.open_ring_buffer { |record| raise "unexpected event" }
  waiter = Thread.new do
    begin
      maps.ring_buffer_poll
      raise "closed poll unexpectedly returned"
    rescue Melocore::StateError
      true
    end
  end
  sleep 0.05
  bpf.close
  raise "blocked poll did not observe close" unless waiter.value
end
raise "ring registration leaked descriptors" unless Dir.children("/proc/self/fd").size == before
