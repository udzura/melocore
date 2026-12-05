require "strscan"

class MelocoreConfig
  attr_reader :skip_maps, :ring_buffers

  def self.read(path, object)
    if path.nil?
      path = "melocore.toml"
      return new(path, "") unless File.exist?(path)
    end
    raise "expected a config file: #{path}" unless File.file?(path)
    new(path, File.read(path)).parse(object)
  end

  def initialize(path, text)
    @path = path
    @input = StringScanner.new(text)
    @skip_maps = []
    @ring_buffers = {}
  end

  def parse(object)
    tables = {}
    table = nil
    keys = {}
    rings = false
    whitespace
    until @input.eos?
      if @input.scan(/\[/)
        unless @input.scan(/[ \t]*objects[ \t]*\.[ \t]*([a-z][a-z0-9]*(?:_[a-z0-9]+)*)[ \t]*(?:\.[ \t]*(ring_buffers)[ \t]*)?\]/)
          invalid("expected [objects.NAME] or [objects.NAME.ring_buffers]")
        end
        table = @input[1]
        rings = @input[2] == "ring_buffers"
        section = rings ? "#{table}.ring_buffers" : table
        invalid("duplicate table #{section}") if tables.key?(section)
        tables[section] = true
        keys = {}
      else
        invalid("expected [objects.NAME]") unless table
        key = @input.scan(/[\w-]+/)
        invalid("expected a key") unless key
        invalid("duplicate #{key}") if keys.key?(key)
        keys[key] = true
        if rings
          invalid("expected #{key} = \"struct_name\"") unless @input.scan(/[ \t]*=[ \t]*/)
          tag = quoted_name("struct")
          invalid("expected a C struct name") unless /\A[a-zA-Z_][a-zA-Z_0-9]*\z/.match?(tag)
          @ring_buffers[key] = tag if table == object
        else
          invalid("unknown key #{key.inspect}") unless key == "skip_maps"
          names = map_names
          @skip_maps = names if table == object
        end
      end
      @input.scan(/[ \t]*(?:#[^\r\n]*)?/)
      invalid("expected end of line") unless @input.eos? || @input.scan(/\r?\n/)
      whitespace
    end
    self
  end

  private

  def map_names
    invalid("expected skip_maps = [...]") unless @input.scan(/[ \t]*=[ \t]*\[/)
    names = []
    whitespace
    until @input.scan(/\]/)
      names << quoted_name("map")
      whitespace
      break if @input.scan(/\]/)
      invalid("expected ',' or ']'") unless @input.scan(/,/)
      whitespace
    end
    names
  end

  def quoted_name(kind)
    token = @input.scan(/"[^"\\\x00-\x1f]+"|'[^'\x00-\x1f]+'/)
    invalid("expected a quoted #{kind} name") unless token
    token[1...-1]
  end

  def whitespace
    @input.scan(/(?:[ \t]|\r?\n|#[^\r\n]*)*/)
  end

  def invalid(message)
    line = @input.string.byteslice(0, @input.pos).count("\n") + 1
    raise "#{@path}:#{line}: #{message}"
  end
end
