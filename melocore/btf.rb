require_relative "sections"
require_relative "structs"

# libbpf resolves ELF relocations in DATASEC offsets when opening the object.
module Btf
  STRUCT_OPS = 26
  RINGBUF = 27

  class MapDefinition
    attr_reader :ruby_class, :entries, :layout

    def initialize(ruby_class, entries, layout)
      @ruby_class = ruby_class
      @entries = entries
      @layout = layout
    end
  end

  ffi_lib "bpf"
  ffi_func :bpf_object__open_mem, [:binstr, :size_t, :ptr], :ptr
  ffi_func :libbpf_get_error, [:ptr], :long
  ffi_func :bpf_object__close, [:ptr], :void
  ffi_func :bpf_object__btf, [:ptr], :ptr
  ffi_func :bpf_object__next_program, [:ptr, :ptr], :ptr
  ffi_func :bpf_program__section_name, [:ptr], :str
  ffi_func :bpf_object__next_map, [:ptr, :ptr], :ptr
  ffi_func :bpf_map__is_internal, [:ptr], :uint8
  ffi_func :bpf_map__name, [:ptr], :str
  ffi_func :bpf_map__type, [:ptr], :int
  ffi_func :bpf_map__max_entries, [:ptr], :uint32
  ffi_func :bpf_map__value_size, [:ptr], :uint32
  ffi_func :bpf_map__btf_key_type_id, [:ptr], :uint32
  ffi_func :bpf_map__btf_value_type_id, [:ptr], :uint32
  ffi_func :btf__resolve_type, [:ptr, :uint32], :int
  ffi_func :btf__type_cnt, [:ptr], :uint32
  ffi_func :btf__find_by_name_kind, [:ptr, :str, :uint32], :int
  ffi_func :btf__type_by_id, [:ptr, :uint32], :ptr
  ffi_func :btf__name_by_offset, [:ptr, :uint32], :str
  ffi_func :memcpy, [:ptr, :ptr, :size_t], :ptr

  # struct btf_type consists of three u32 fields followed by kind-specific data.
  ffi_read_u32 :name_offset, 0
  ffi_read_u32 :type_info, 4
  ffi_read_u32 :size_or_type, 8
  ffi_read_u32 :int_encoding, 12

  def self.unsigned?(btf, id, width)
    base = Btf.btf__resolve_type(btf, id)
    return false if base <= 0
    ptr = Btf.btf__type_by_id(btf, base)
    Btf.type_info(ptr) >> 24 == 1 && Btf.size_or_type(ptr) == width && Btf.int_encoding(ptr) == width * 8
  end

  def self.uses_tcx?(obj)
    prog = Btf.bpf_object__next_program(obj, nil)
    while prog != nil
      return true if MelocoreSections.tcx?(Btf.bpf_program__section_name(prog))
      prog = Btf.bpf_object__next_program(obj, prog)
    end
    false
  end

  def self.hid_ops?(btf, map_name)
    # Older libbpf versions leave the struct_ops map's value type ID unset.
    # The ELF variable has the same name as its map on all versions.
    var = Btf.btf__find_by_name_kind(btf, map_name, 14)
    return false if var <= 0
    id = Btf.btf__resolve_type(btf, var)
    return false if id <= 0
    ptr = Btf.btf__type_by_id(btf, id)
    return false unless kind(ptr) == 4 && Btf.btf__name_by_offset(btf, Btf.name_offset(ptr)) == "hid_bpf_ops"

    # The runtime writes only the leading int, leaving callback relocations intact.
    raise "empty hid_bpf_ops" if (Btf.type_info(ptr) & 0xffff).zero?
    data = IO::Buffer.new(24)
    Btf.memcpy(data, ptr, 24)
    name = Btf.btf__name_by_offset(btf, data.get_value(:u32, 12))
    member = integer_member(btf, data.get_value(:u32, 16), 0, "hid_bpf_ops.hid_id")
    unless name == "hid_id" && data.get_value(:u32, 20).zero? && !member.array && member.signed && member.width == 4
      raise "expected hid_bpf_ops to start with int hid_id"
    end
    true
  end

  def self.maps_for(obj, btf, skip_maps, ring_buffers, hid_maps)
    maps = {}
    layouts = {}
    missing = skip_maps.dup
    map = nil
    while (map = Btf.bpf_object__next_map(obj, map)) != nil
      if Btf.bpf_map__is_internal(map) == 0
        name = Btf.bpf_map__name(map)
        if skip_maps.include?(name)
          missing.delete(name)
          next
        end
        identifier(name)
        type = Btf.bpf_map__type(map)
        if ring_buffers.key?(name) && type != RINGBUF
          raise "#{name}: expected a ring buffer map"
        end
        layout = nil
        case type
        when STRUCT_OPS
          raise "#{name}: unsupported struct_ops type" unless hid_ops?(btf, name)
          hid_maps << name
          next
        when RINGBUF
          ruby_class = "MelocoreRingBuffer"
          if ring_buffers.key?(name)
            id = struct_id(btf, ring_buffers[name], name)
            layout = struct_layout(btf, id, layouts, name)
          end
        when 1, 2
          ruby_class = type == 1 ? "MelocoreHashMap" : "MelocoreArrayMap"
          raise "#{name}: expected u32 key" unless unsigned?(btf, Btf.bpf_map__btf_key_type_id(map), 4)
          value_id = Btf.bpf_map__btf_value_type_id(map)
          unless unsigned?(btf, value_id, 8)
            layout = struct_layout(btf, value_id, layouts, name)
            raise "#{name}: BTF size differs from map value size" unless layout.size == Btf.bpf_map__value_size(map)
          end
        else
          raise "#{name}: unsupported BPF map type #{type}"
        end
        maps[name] = MapDefinition.new(ruby_class, Btf.bpf_map__max_entries(map), layout)
      end
    end
    raise "unknown map(s) to skip: #{missing.join(', ')}" unless missing.empty?
    unknown = ring_buffers.keys - maps.keys - skip_maps
    raise "unknown ring buffer(s): #{unknown.join(', ')}" unless unknown.empty?
    maps
  end

  def self.fields_for(btf)
    fields = {}
    section = Btf.btf__find_by_name_kind(btf, ".rodata", 15)
    if section > 0
      ptr = Btf.btf__type_by_id(btf, section)
      count = Btf.type_info(ptr) & 0xffff
      # A DATASEC record has one {type, offset, size} triple per variable.
      size = 12 + 12 * count
      record = IO::Buffer.new(size)
      Btf.memcpy(record, ptr, size)
      count.times do |i|
        pos = 12 + i * 12
        var = Btf.btf__type_by_id(btf, record.get_value(:u32, pos))
        name = identifier(Btf.btf__name_by_offset(btf, Btf.name_offset(var)))
        unless record.get_value(:u32, pos + 8) == 4 && unsigned?(btf, Btf.size_or_type(var), 4)
          raise "#{name}: expected u32 .rodata"
        end
        fields[name] = record.get_value(:u32, pos + 4)
      end
    end
    fields
  end

  def self.identifier(name)
    reserved = %w[alias and begin break case class def defined do else elsif end ensure false for if in module next nil not or redo rescue retry return self super then true undef unless until when while yield]
    unless /\A[a-z][a-z0-9_]*\z/.match?(name) && !reserved.include?(name) && !Object.new.respond_to?(name, true)
      raise "unsupported Ruby identifier #{name.inspect}"
    end
    name
  end
end
