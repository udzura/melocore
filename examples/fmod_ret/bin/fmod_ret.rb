require_relative "../generated/fmod_ret"

pid = Process.pid
pgid = Process.getpgid(pid)
puts "before: getpgid(#{pid}) = #{pgid}"

FmodRet.run(target_tgid: pid) do |bpf|
  # A nonzero PID takes the path through security_task_getpgid.
  begin
    Process.getpgid(pid)
    raise "expected getpgid to fail"
  rescue Errno::EPERM
    puts "attached: getpgid(#{pid}) = EPERM"
  end
end

restored = Process.getpgid(pid)
raise "process group changed" unless restored == pgid
puts "detached: getpgid(#{pid}) = #{restored}"
