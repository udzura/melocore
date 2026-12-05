module Melocore
  class StateError < RuntimeError
  end

  ENOENT = 2

  ffi_lib "bpf"
  ffi_func :bpf_object__open_file, [:str, :ptr], :ptr
  ffi_func :bpf_object__open_mem, [:binstr, :size_t, :ptr], :ptr
  ffi_func :bpf_object__close, [:ptr], :void
  ffi_func :libbpf_get_error, [:ptr], :long
  ffi_func :bpf_object__load, [:ptr], :int
  ffi_func :bpf_object__next_program, [:ptr, :ptr], :ptr
  ffi_func :bpf_program__attach, [:ptr], :ptr
  ffi_func :bpf_program__section_name, [:ptr], :str
  ffi_func :bpf_program__name, [:ptr], :str
  ffi_func :bpf_link__destroy, [:ptr], :int
  ffi_func :bpf_object__find_map_by_name, [:ptr, :str], :ptr
  ffi_func :bpf_map__fd, [:ptr], :int
  ffi_func :bpf_map__lookup_elem, [:ptr, :buffer_in, :size_t, :ptr, :size_t, :long], :int
  ffi_func :bpf_map__update_elem, [:ptr, :buffer_in, :size_t, :buffer_in, :size_t, :long], :int
  ffi_func :bpf_map__lookup_and_delete_elem, [:ptr, :buffer_in, :size_t, :ptr, :size_t, :long], :int
  ffi_func :bpf_map__get_next_key, [:ptr, :ptr, :ptr, :size_t], :int
  ffi_func :bpf_map__initial_value, [:ptr, :ptr], :ptr
  ffi_func :memcpy, [:ptr, :ptr, :size_t], :ptr

  def self.check(operation, rc)
    raise "#{operation} failed (errno #{-rc})" if rc < 0
  end
end

class MelocoreLink
  def initialize(handle)
    @handle = handle
  end

  def close
    Melocore.bpf_link__destroy(@handle)
  end
end

class MelocoreSession
  attr_reader :ring_registry

  def initialize(name, elf: nil)
    @object = if elf.nil?
                Melocore.bpf_object__open_file(name, nil)
              else
                Melocore.bpf_object__open_mem(elf, elf.bytesize, nil)
              end
    rc = Melocore.libbpf_get_error(@object)
    Melocore.check("open #{name}", rc)
    @state = :open
    @links = []
    @ring_registry = MelocoreRingRegistry.new
    @close_mutex = Mutex.new
  end

  def load!
    raise Melocore::StateError, "load! requires an open object" unless @state == :open
    rc = Melocore.bpf_object__load(@object)
    close if rc < 0
    Melocore.check("load", rc)
    @state = :loaded
  end

  def attach!
    attach_programs { |program| Melocore.bpf_program__attach(program) }
  end

  def attach_programs
    raise Melocore::StateError, "attach! requires a loaded object" unless @state == :loaded
    program = Melocore.bpf_object__next_program(@object, nil)
    while program != nil
      link = yield program
      rc = Melocore.libbpf_get_error(link)
      if rc < 0
        name = Melocore.bpf_program__name(program)
        section = Melocore.bpf_program__section_name(program)
        close
        Melocore.check("attach #{name} (#{section})", rc)
      end
      @links << MelocoreLink.new(link)
      program = Melocore.bpf_object__next_program(@object, program)
    end
    @state = :attached
  end

  private :attach_programs

  def close
    @close_mutex.synchronize do
      return if @state == :closed
      @state = :closed
      @ring_registry.close
      @links.each { |link| link.close }
      Melocore.bpf_object__close(@object)
    end
  end

  def find_map(name)
    raise Melocore::StateError, "object is closed" if @state == :closed
    map = Melocore.bpf_object__find_map_by_name(@object, name)
    raise "missing BPF map #{name}" if map == nil
    map
  end

  def configure_u32(offset, value)
    raise Melocore::StateError, "configuration requires an open object" unless @state == :open
    raise RangeError, "expected u32" unless value >= 0 && value <= 0xffffffff
    map = find_map(".rodata")
    size_out = IO::Buffer.new(8)
    data = Melocore.bpf_map__initial_value(map, size_out)
    raise "missing .rodata initial value" if data == nil
    size = size_out.get_value(:u64, 0)
    raise "invalid .rodata offset" if offset < 0 || offset + 4 > size
    bytes = IO::Buffer.new(size)
    Melocore.memcpy(bytes, data, size)
    bytes.set_value(:u32, offset, value)
    Melocore.memcpy(data, bytes, size)
  end

  def ring_buffer(name, capacity)
    @ring_registry.fetch(self, name, capacity)
  end

  def loaded_map(name)
    raise Melocore::StateError, "map access requires a loaded object" unless @state == :loaded || @state == :attached
    find_map(name)
  end
end

class MelocoreU32Map
  def initialize(session, name, entries)
    @session = session
    @name = name
    @entries = entries
  end

  def key_buffer(index)
    raise RangeError, "expected u32 key" unless index >= 0 && index <= 0xffffffff
    key = IO::Buffer.new(4)
    key.set_value(:u32, 0, index)
    key
  end

  def update_value(key, value)
    map = @session.loaded_map(@name)
    Melocore.check("update #{@name}", Melocore.bpf_map__update_elem(map, key, 4, value, value.size, 0))
  end
  private :update_value
end

class MelocoreU32U64Map < MelocoreU32Map
  def value_size
    8
  end

  def decode(value)
    value.get_value(:u64, 0)
  end

  def []=(index, number)
    raise RangeError, "expected u64" unless number >= 0 && number <= 0xffffffffffffffff
    key = key_buffer(index)
    value = IO::Buffer.new(8)
    value.set_value(:u64, 0, number)
    update_value(key, value)
  end
end

module MelocoreArrayAccess
  def key_buffer(index)
    raise IndexError, "array index #{index} out of bounds" unless index >= 0 && index < @entries
    super(index)
  end

  def [](index)
    key = key_buffer(index)
    value = IO::Buffer.new(value_size)
    map = @session.loaded_map(@name)
    Melocore.check("lookup #{@name}", Melocore.bpf_map__lookup_elem(map, key, 4, value, value_size, 0))
    decode(value)
  end
end

module MelocoreHashAccess
  def [](index)
    key = key_buffer(index)
    value = IO::Buffer.new(value_size)
    map = @session.loaded_map(@name)
    rc = Melocore.bpf_map__lookup_elem(map, key, 4, value, value_size, 0)
    return nil if rc == -Melocore::ENOENT
    Melocore.check("lookup #{@name}", rc)
    decode(value)
  end

  def delete(index)
    key = key_buffer(index)
    value = IO::Buffer.new(value_size)
    map = @session.loaded_map(@name)
    rc = Melocore.bpf_map__lookup_and_delete_elem(map, key, 4, value, value_size, 0)
    return nil if rc == -Melocore::ENOENT
    Melocore.check("delete #{@name}", rc)
    decode(value)
  end

  def each_pair
    current = IO::Buffer.new(4)
    following = IO::Buffer.new(4)
    seen = {}
    # A concurrently deleted cursor can restart traversal at the first key.
    # Bound the walk and yield each observed key at most once.
    @entries.times do |step|
      map = @session.loaded_map(@name)
      rc = if step.zero?
             Melocore.bpf_map__get_next_key(map, nil, following, 4)
           else
             Melocore.bpf_map__get_next_key(map, current, following, 4)
           end
      break if rc == -Melocore::ENOENT
      Melocore.check("iterate #{@name}", rc)
      index = following.get_value(:u32, 0)
      unless seen.key?(index)
        seen[index] = true
        value = self[index]
        yield index, value unless value.nil?
      end
      current.set_value(:u32, 0, index)
    end
    self
  end
end

class MelocoreArrayMap < MelocoreU32U64Map
  include MelocoreArrayAccess
end

class MelocoreHashMap < MelocoreU32U64Map
  include MelocoreHashAccess
end

# Used by previously generated skeletons.
MelocoreCounterArray = MelocoreArrayMap

require_relative "melocore/ring_buffer"
require_relative "melocore/ring_registry"
require_relative "melocore/struct_value"
