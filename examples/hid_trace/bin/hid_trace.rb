require_relative "../generated/hid_trace"
require "yuuhi"

Yuuhi::Joystick.open do |stick|
  hid_id = stick.hid_id
  HidTrace.run(hid_id: hid_id) do |bpf|
    reports = bpf.maps.reports
    puts "Tracing Yuuhi joystick hid_id=#{hid_id}"
    [[3, -2], [50, -30], [0, 0]].each do |point|
      stick.move(point[0], point[1])
      count = reports.poll(timeout_ms: 1000) do |bytes|
        raise "expected a two-byte joystick report" unless bytes.bytesize == 2
        axes = bytes.unpack("cc")
        puts "sent=#{point.inspect} traced=#{axes.inspect}"
        raise "HID report mismatch" unless axes == point
      end
      raise "expected one HID report, got #{count}" unless count == 1
    end
  end
end
