parent_tgid Process.pid

report do |counts|
  abort "Could not run /usr/bin/true" unless system("/usr/bin/true")
  puts "execs=#{counts[0]}"
end
