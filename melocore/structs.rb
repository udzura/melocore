module Btf
  class Layout
    attr_reader :id, :klass, :size, :members

    def initialize(id, klass, size, members)
      @id = id
      @klass = klass
      @size = size
      @members = members
    end
  end

  class Member
    attr_reader :offset, :size, :format, :array, :width, :signed

    def initialize(offset, size, format, array, width, signed)
      @offset = offset
      @size = size
      @format = format
      @array = array
      @width = width
      @signed = signed
    end
  end

  def self.kind(ptr)
    (Btf.type_info(ptr) >> 24) & 31
  end

  def self.struct_id(btf, tag, map)
    found = 0
    (1...Btf.btf__type_cnt(btf)).each do |id|
      ptr = Btf.btf__type_by_id(btf, id)
      next unless kind(ptr) == 4 && Btf.btf__name_by_offset(btf, Btf.name_offset(ptr)) == tag
      raise "#{map}: ambiguous struct #{tag} in BTF" unless found.zero?
      found = id
    end
    if found.zero?
      raise "#{map}: struct #{tag} missing from BTF. Compile with -g and retain the type with: struct #{tag} *#{tag}_type __attribute__((used));"
    end
    found
  end

  def self.struct_layout(btf, id, layouts, map)
    base = Btf.btf__resolve_type(btf, id)
    raise "#{map}: missing BTF value type" if base <= 0
    ptr = Btf.btf__type_by_id(btf, base)
    raise "#{map}: expected u64 or struct value" unless kind(ptr) == 4
    tag = Btf.btf__name_by_offset(btf, Btf.name_offset(ptr))
    raise "#{map}: expected a named struct" if tag.empty?
    klass = program_class(tag)
    if layouts.key?(klass)
      existing = layouts[klass]
      raise "#{map}: conflicting struct name #{klass}" unless existing.id == base
      return existing
    end
    size = Btf.size_or_type(ptr)
    raise "#{tag}: empty struct" if size.zero?
    info = Btf.type_info(ptr)
    count = info & 0xffff
    # Each btf_member stores a name offset, type ID and bit offset.
    data = IO::Buffer.new(12 + 12 * count)
    Btf.memcpy(data, ptr, data.size)
    members = {}
    count.times do |i|
      pos = 12 + i * 12
      name = identifier(Btf.btf__name_by_offset(btf, data.get_value(:u32, pos)))
      field = "#{tag}.#{name}"
      raise "#{field}: reserved struct accessor" if name == "with"
      raise "#{field}: duplicate member" if members.key?(name)
      bits = data.get_value(:u32, pos + 8)
      if (info >> 31 != 0 && bits >> 24 != 0) || bits % 8 != 0
        raise "#{field}: unsupported bitfield"
      end
      member = integer_member(btf, data.get_value(:u32, pos + 4), bits / 8, field)
      raise "#{field}: outside struct" if member.offset + member.size > size
      members[name] = member
    end
    layouts[klass] = Layout.new(base, klass, size, members)
  end

  def self.integer_member(btf, id, offset, field)
    base = Btf.btf__resolve_type(btf, id)
    raise "#{field}: missing BTF type" if base <= 0
    ptr = Btf.btf__type_by_id(btf, base)
    array = kind(ptr) == 3
    length = 1
    if array
      # btf_array follows the type header: element type, index type, count.
      data = IO::Buffer.new(24)
      Btf.memcpy(data, ptr, 24)
      length = data.get_value(:u32, 20)
      raise "#{field}: expected a fixed-length array" if length.zero?
      base = Btf.btf__resolve_type(btf, data.get_value(:u32, 12))
      raise "#{field}: missing BTF element type" if base <= 0
      ptr = Btf.btf__type_by_id(btf, base)
    end
    raise "#{field}: expected an integer or integer array" unless kind(ptr) == 1
    width = Btf.size_or_type(ptr)
    encoding = Btf.int_encoding(ptr)
    unless [1, 2, 4, 8].include?(width) && (encoding & 0xffffff) == width * 8 && (encoding >> 24) <= 3
      raise "#{field}: unsupported integer encoding"
    end
    signed = (encoding >> 24) & 1 == 1
    format = case width
             when 1 then signed ? "c" : "C"
             when 2 then signed ? "s<" : "S<"
             when 4 then signed ? "l<" : "L<"
             else signed ? "q<" : "Q<"
             end
    if array && width == 1 && (!signed || Btf.btf__name_by_offset(btf, Btf.name_offset(ptr)) == "char")
      format = ""
    end
    Member.new(offset, width * length, format, array, width, signed)
  end
end
