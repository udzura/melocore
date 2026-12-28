require_relative "../../exec_count/generated/exec_count"

# Only the launcher and the user's rules run in the interpreter.
class ExecCountRules
  def parent_tgid(pid)
    @parent_tgid = pid
  end

  def report(&block)
    @report = block
  end

  def run
    raise ArgumentError, "report block required" unless @report
    ExecCount.run(parent_tgid: @parent_tgid) do |bpf|
      @report.call(bpf.maps.exec_count)
    end
  end
end

abort "Usage: exec_count_flux RULES.rb" unless ARGV.size == 1
path = File.expand_path(ARGV[0])
rules = ExecCountRules.new
rules.instance_eval(File.read(path), path, 1)
rules.run
