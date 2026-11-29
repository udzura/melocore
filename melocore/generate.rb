require "digest"
require "erb"
require "fiddle/import"
require "fileutils"
require "pathname"
require "tempfile"

# All inspection is performed on the same ELF bytes that will be published.
# libbpf applies ELF relocations to BTF DATASEC offsets when opening the object.
module Btf
  extend Fiddle::Importer
  dlload "libbpf.so.1"
  extern "void* bpf_object__open_mem(void*, size_t, void*)"
  extern "void bpf_object__close(void*)"
  extern "void* bpf_object__btf(void*)"
  extern "void* bpf_object__next_map(void*, void*)"
  extern "char bpf_map__is_internal(void*)"
  extern "char* bpf_map__name(void*)"
  extern "unsigned int bpf_map__type(void*)"
  extern "unsigned int bpf_map__max_entries(void*)"
  extern "unsigned int bpf_map__btf_key_type_id(void*)"
  extern "unsigned int bpf_map__btf_value_type_id(void*)"
  extern "int btf__resolve_type(void*, unsigned int)"
  extern "int btf__find_by_name_kind(void*, char*, unsigned int)"
  extern "void* btf__type_by_id(void*, unsigned int)"
  extern "char* btf__name_by_offset(void*, unsigned int)"

  def self.unsigned?(btf, id, width)
    id = btf__resolve_type(btf, id)
    return false if id <= 0
    ptr = btf__type_by_id(btf, id)
    _, info, size = ptr[0, 12].unpack("V3")
    (info >> 24) == 1 && size == width && ptr[12, 4].unpack1("V") == width * 8
  end

  def self.schema(bytes)
    raise "expected a little-endian BPF ELF" unless bytes.start_with?("\x7fELF".b) && bytes.getbyte(5) == 1 && bytes.byteslice(18, 2).unpack1("v") == 247
    obj = bpf_object__open_mem(bytes, bytes.bytesize, nil)
    raise "libbpf could not open input (errno #{Fiddle.last_error})" if obj.null?
    begin
      btf = bpf_object__btf(obj)
      raise "missing BTF; compile with -g" if btf.null?
      maps = {}
      map = nil
      until (map = bpf_object__next_map(obj, map)).null?
        next unless bpf_map__is_internal(map).zero?
        name = identifier(bpf_map__name(map).to_s)
        unless bpf_map__type(map) == 2 && unsigned?(btf, bpf_map__btf_key_type_id(map), 4) && unsigned?(btf, bpf_map__btf_value_type_id(map), 8)
          raise "#{name}: expected ARRAY<u32, u64>"
        end
        maps[name] = bpf_map__max_entries(map)
      end
      fields = {}
      section = btf__find_by_name_kind(btf, ".rodata", 15)
      if section > 0
        ptr = btf__type_by_id(btf, section)
        count = ptr[4, 4].unpack1("V") & 0xffff
        count.times do |i|
          id, offset, size = ptr[12 + i * 12, 12].unpack("V3")
          var = btf__type_by_id(btf, id)
          name_offset, _, type = var[0, 12].unpack("V3")
          name = identifier(btf__name_by_offset(btf, name_offset).to_s)
          raise "#{name}: expected u32 .rodata" unless size == 4 && unsigned?(btf, type, 4)
          fields[name] = offset
        end
      end
      [maps, fields]
    ensure
      bpf_object__close(obj)
    end
  end

  def self.identifier(name)
    reserved = %w[alias and begin break case class def defined do else elsif end ensure false for if in module next nil not or redo rescue retry return self super then true undef unless until when while yield]
    unless /\A[a-z][a-z0-9_]*\z/.match?(name) && !reserved.include?(name) && !Object.method_defined?(name) && !Object.private_method_defined?(name)
      raise "unsupported Ruby identifier #{name.inspect}"
    end
    name
  end
end

def atomic_write(path, data)
  Tempfile.create(".melocore-", File.dirname(path)) do |file|
    file.binmode
    file.write(data)
    file.chmod(0o644)
    file.close
    File.rename(file.path, path)
  end
end

def create_once(path, content)
  File.open(path, "wx") { |file| file.write(content) }
rescue Errno::EEXIST
  # The manifest and application belong to the user after the first generation.
end

def generate(source, out)
  name = File.basename(source).delete_suffix(".bpf.o")
  raise "expected a snake_case.bpf.o filename" unless File.basename(source) == "#{name}.bpf.o" && /\A[a-z][a-z0-9]*(?:_[a-z0-9]+)*\z/.match?(name)
  klass = name.split("_").map(&:capitalize).join
  raise "reserved class name #{klass}" if Object.const_defined?(klass) || klass.start_with?("Melocore")
  bytes = File.binread(source)
  maps, fields = Btf.schema(bytes)
  # Publish the new skeleton last. Existing executables can keep using their ELF.
  artifact = "bpf/#{Digest::SHA256.hexdigest(bytes)}/#{name}.bpf.o"
  template = File.read(File.join(__dir__, "skeleton.rb.erb"))
  skeleton = ERB.new(template, trim_mode: "-").result(binding)
  root = Pathname.new(File.expand_path("..", __dir__))
  target = Pathname.new(File.expand_path(out))
  dep = root.relative_path_from(target).to_s.dump
  %W[generated bin #{File.dirname(artifact)}].each { |dir| FileUtils.mkdir_p(target.join(dir)) }
  atomic_write(target.join(artifact), bytes)
  atomic_write(target.join("generated", "#{name}.rb"), skeleton)
  create_once(target.join("spin.toml"), "[dependencies]\nmelocore = { path = #{dep} }\n")
  create_once(target.join("bin", "#{name}.rb"), <<~APP)
    require_relative "../generated/#{name}"

    #{klass}.run do |bpf|
      sleep 1
      #{maps.empty? ? 'puts "Observation finished"' : "puts bpf.maps.#{maps.keys.first}[0]"}
    end
  APP
end

abort "usage: melocore gen NAME.bpf.o --out DIR" unless ARGV.size == 4 && ARGV[0] == "gen" && ARGV[2] == "--out"
begin
  generate(ARGV[1], ARGV[3])
rescue StandardError => e
  abort "melocore: #{e.message}"
end
