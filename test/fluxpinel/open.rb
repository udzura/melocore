# Run with the project interpreter, which already has the native skeleton.
session = nil
begin
  Records.open do |bpf|
    session = bpf
    bpf.rodata.target_tgid = Process.pid
    raise "handler error"
  end
rescue RuntimeError => e
  raise unless e.message == "handler error"
end

begin
  session.rodata.target_tgid = 0
  raise "session stayed open after an exception"
rescue Melocore::StateError
end
