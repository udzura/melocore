require_relative "../generated/exec_by_uid"

ExecByUid.open do |bpf|
  bpf.load!
  counts = bpf.maps.exec_by_uid
  counts.each_pair { |key, value| raise "expected empty hash" }
  raise "missing key" unless counts[0xffffffff].nil?
  counts[0] = 0
  counts[0xffffffff] = 0xffffffffffffffff
  raise "zero value" unless counts[0] == 0
  raise "u64 value" unless counts[0xffffffff] == 0xffffffffffffffff
  pairs = 0
  counts.each_pair do |key, value|
    case key
    when 0
      raise "expected zero" unless value == 0
    when 0xffffffff
      raise "expected u64 max" unless value == 0xffffffffffffffff
    else
      raise "unexpected key"
    end
    pairs += 1
  end
  raise "expected both entries" unless pairs == 2
  counts[0xffffffff] = 7
  raise "update failed" unless counts[0xffffffff] == 7
  begin
    counts[0x100000000] = 2
    raise "out-of-range key accepted"
  rescue RangeError
  end
  raise "missing delete" unless counts.delete(42).nil?
  raise "delete result" unless counts.delete(0xffffffff) == 7
  raise "key survived delete" unless counts[0xffffffff].nil?
  bpf.close
  begin
    counts.each_pair { |key, value| raise "stale key" }
    raise "closed map accepted"
  rescue Melocore::StateError
  end
end

ExecByUid.run do |bpf|
  uid = Process.uid
  3.times { raise "true failed" unless system("/usr/bin/true") }
  observed = false
  bpf.maps.exec_by_uid.each_pair do |key, value|
    if key == uid
      raise "missed exec" unless value >= 3
      puts "uid=#{key} execs=#{value}"
      observed = true
    end
  end
  raise "test UID missing" unless observed
end
