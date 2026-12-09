require_relative "../generated/lsm_file_open"

LsmFileOpen.run(target_tgid: Process.pid) do |bpf|
  File.open("/dev/null", "r") { puts "attached: read open allowed" }
  begin
    File.open("/dev/null", "w") { raise "expected write open to fail" }
  rescue Errno::EACCES
    puts "attached: write open denied (EACCES)"
  end
end

File.open("/dev/null", "w") { puts "detached: write open allowed" }
