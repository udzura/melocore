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
end
