require_relative "../generated/exec_by_uid"

ExecByUid.run do |bpf|
  sleep 5
  bpf.maps.exec_by_uid.each_pair do |uid, count|
    puts "uid=#{uid} execs=#{count}"
  end
end
