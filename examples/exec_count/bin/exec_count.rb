require_relative "../generated/exec_count"

usage = "Usage: exec_count [true | all [SECONDS]]"
case ARGV.fetch(0, "true")
when "true"
  abort usage if ARGV.size > 1
  ExecCount.run(parent_tgid: Process.pid) do |bpf|
    abort "Could not run /usr/bin/true" unless system("/usr/bin/true")
    puts bpf.maps.exec_count[0]
  end
when "all"
  duration = ARGV.fetch(1, "5")
  abort usage if ARGV.size > 2 || !duration.match?(/\A[0-9]+\z/)
  seconds = duration.to_i
  abort "SECONDS must be positive" unless seconds > 0

  ExecCount.run do |bpf|
    warn "Counting system-wide execs for #{seconds}s..."
    sleep seconds
    puts bpf.maps.exec_count[0]
  end
else
  abort usage
end
