require "strscan"

# The generator accepts object tables and arrays of quoted map names.
class MelocoreConfig
  def self.skip_maps(path, object)
    if path.nil?
      path = "melocore.toml"
      return [] unless File.exist?(path)
    end
    raise "expected a config file: #{path}" unless File.file?(path)
    MelocoreConfig.new(path).parse(object)
  end

  def initialize(path)
    @path = path
    @input = StringScanner.new(File.read(path))
  end

  def parse(object)
    tables = {}
    table = nil
    selected = []
    whitespace
    until @input.eos?
      if @input.scan(/\[/)
        unless @input.scan(/[ \t]*objects[ \t]*\.[ \t]*([a-z][a-z0-9]*(?:_[a-z0-9]+)*)[ \t]*\]/)
          invalid("expected [objects.NAME]")
        end
        table = @input[1]
        invalid("duplicate object #{table}") if tables.key?(table)
        tables[table] = false
      else
        invalid("expected [objects.NAME]") unless table
        key = @input.scan(/[\w-]+/)
        invalid("unknown key #{key.inspect}") unless key == "skip_maps"
        invalid("duplicate skip_maps") if tables[table]
        tables[table] = true
        names = map_names
        selected = names if table == object
      end
      @input.scan(/[ \t]*(?:#[^\r\n]*)?/)
      invalid("expected end of line") unless @input.eos? || @input.scan(/\r?\n/)
      whitespace
    end
    selected
  end

  private

  def map_names
    invalid("expected skip_maps = [...]") unless @input.scan(/[ \t]*=[ \t]*\[/)
    names = []
    whitespace
    until @input.scan(/\]/)
      token = @input.scan(/"[^"\\\x00-\x1f]+"|'[^'\x00-\x1f]+'/)
      invalid("expected a quoted map name") unless token
      names << token[1...-1]
      whitespace
      break if @input.scan(/\]/)
      invalid("expected ',' or ']'") unless @input.scan(/,/)
      whitespace
    end
    names
  end

  def whitespace
    @input.scan(/(?:[ \t]|\r?\n|#[^\r\n]*)*/)
  end

  def invalid(message)
    line = @input.string.byteslice(0, @input.pos).count("\n") + 1
    raise "#{@path}:#{line}: #{message}"
  end
end
