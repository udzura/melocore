require_relative "generated/records"

module LibC
  ffi_func :getpgid, [:int], :int
end

def check_state(state)
  raise "wrong record type" unless state.is_a?(Records::SyscallState)
  raise "wrong tid" unless state.tid == Process.pid
  raise "wrong signed return" unless state.ret == -42
  raise "wrong arguments: #{state.args.inspect}" unless state.args == [1, 2, 3, 4, 5, 0xffffffffffffffff]
  raise "wrong signed array" unless state.codes == [-2, 1]
  raise "wrong char array" unless state.comm == "a\0b\0".b
  raise "wrong byte array" unless state.bytes == "\xff\0".b && state.bytes.encoding == Encoding::BINARY
end

Records.run(target_tgid: Process.pid) do |bpf|
  inflight = bpf.maps.inflight
  latest = bpf.maps.latest
  raise "missing key" unless inflight[Process.pid].nil?
  before = latest[0]
  LibC.getpgid(0)
  raise "snapshot changed" unless before.tid == 0
  check_state(latest[0])
  check_state(inflight[Process.pid])
  keys = []
  inflight.each_pair do |key, state|
    keys << key
    check_state(state)
  end
  raise "wrong keys" unless keys == [Process.pid]
  check_state(inflight.delete(Process.pid))
  raise "delete failed" unless inflight.delete(Process.pid).nil?

  events = bpf.maps.events
  events.typed.each_record do |event|
    check_state(event)
    break
  end
  begin
    events.typed.poll(timeout_ms: 0) { raise "accepted a short record" }
    raise "missing size error"
  rescue Melocore::RecordSizeError => e
    raise "wrong diagnostic" unless e.message == "events: expected 80 bytes, got 4"
  end
  count = events.poll(timeout_ms: 0) { |bytes| raise "wrong raw size" unless bytes.bytesize == 80 }
  raise "lost next record" unless count == 1

  records = []
  notices = []
  events.typed.open_ring_buffer { |event| records << event }
  bpf.maps.notices.typed.open_ring_buffer { |notice| notices << notice.code }
  LibC.getpgid(0)
  begin
    bpf.maps.ring_buffer_poll(100)
    raise "expected size error during delivery"
  rescue Melocore::RecordSizeError
  end
  bpf.maps.ring_buffer_consume
  raise "wrong record count" unless records.size == 2
  records.each { |event| check_state(event) }
  raise "wrong notices" unless notices == [-3, -3]
  sizes = []
  bpf.maps.events.open_ring_buffer { |bytes| sizes << bytes.bytesize }
  LibC.getpgid(0)
  raise "wrong delivery count" unless bpf.maps.ring_buffer_consume == 4
  raise "raw registration failed" unless sizes == [80, 4, 80] && records.size == 2
  bpf.maps.events.typed.close
  begin
    events.poll(timeout_ms: 0) { raise "unexpected record" }
    raise "reader still open"
  rescue Melocore::StateError
  end
  puts "BTF struct maps and typed ring buffers passed"
end
