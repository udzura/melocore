require "fileutils"
require "pathname"
require_relative "program_name"

def runtime_dependency(target)
  # A checkout build lives in build/bin. A distributed binary uses the published repository.
  root = File.expand_path("../..", File.dirname(File.realpath("/proc/self/exe")))
  if File.file?(File.join(root, "melocore.rb")) && File.file?(File.join(root, "spin.toml"))
    dep = Pathname.new(root).relative_path_from(Pathname.new(target)).to_s
    "{ path = #{dep.dump} }"
  else
    '{ git = "https://github.com/udzura/melocore.git", ref = "v0.3.0" }'
  end
end

def create_once(path, content)
  File.open(path, "wx") { |file| file.write(content) }
rescue Errno::EEXIST
  # Existing project files belong to the user after initialization.
end

def fluxpinel_launcher(name, klass)
  <<~APP
    require_relative "../generated/#{name}"

    class #{klass}Rules
      def initialize
        @options = {}
        @handlers = {}
      end

      def configure(**options)
        @options.merge!(options)
      end

      def report(&block)
        @report = block
      end

      def on_event(map, &handler)
        raise ArgumentError, "on_event requires a block" unless handler
        @handlers[map.to_sym] = handler
      end

      def run
        raise ArgumentError, "expected report or on_event" if !@report && @handlers.empty?
        #{klass}.run(**@options) do |bpf|
          maps = bpf.maps
          @handlers.each do |name, handler|
            reader = maps.public_send(name)
            unless reader.respond_to?(:typed)
              raise ArgumentError, "\#{name} requires a typed ring buffer"
            end
            reader.typed.open_ring_buffer(&handler)
          end
          if @report
            @report.call(bpf)
          else
            loop { maps.ring_buffer_poll(100) }
          end
        end
      end
    end

    abort "Usage: #{name} RULES.rb" unless ARGV.size == 1
    path = File.expand_path(ARGV[0])
    rules = #{klass}Rules.new
    # Rules are trusted Ruby code and run with this process's privileges.
    rules.instance_eval(File.read(path), path, 1)
    rules.run
  APP
end

def init_project(out, fluxpinel: false)
  target = File.expand_path(out)
  name = File.basename(target)
  klass = program_class(name)
  FileUtils.mkdir_p(File.join(target, "bin"))
  FileUtils.mkdir_p(File.join(target, "src"))
  manifest = "[dependencies]\nmelocore = #{runtime_dependency(target)}\n"
  if fluxpinel
    manifest << "\n[fluxpinel]\nnative_root = \"generated/#{name}.rb\"\non_stale = \"build\"\n"
  end
  create_once(File.join(target, "spin.toml"), manifest)
  create_once(File.join(target, "melocore.toml"), <<~TOML)
    # Uncomment both lines and list the maps used only by BPF.
    # [objects.#{name}]
    # skip_maps = []
  TOML
  create_once(File.join(target, ".gitignore"), "build/\n*.bpf.o\ngenerated/embedded/\n")
  launcher = File.join(target, "bin", "#{name}.rb")
  if fluxpinel
    create_once(launcher, fluxpinel_launcher(name, klass))
    create_once(File.join(target, "rules.rb"), <<~RULES)
      report do |bpf|
        sleep 1
        puts bpf.maps.exec_count[0]
      end
    RULES
  else
    create_once(launcher, <<~APP)
      require_relative "../generated/#{name}"

      #{klass}.run do |bpf|
        sleep 1
        puts bpf.maps.exec_count[0]
      end
    APP
  end
  create_once(File.join(target, "src", "#{name}.bpf.c"), <<~C)
    #include <linux/bpf.h>
    #include <bpf/bpf_helpers.h>

    struct {
        __uint(type, BPF_MAP_TYPE_ARRAY);
        __uint(max_entries, 1);
        __type(key, __u32);
        __type(value, __u64);
    } exec_count SEC(".maps");

    SEC("tracepoint/sched/sched_process_exec")
    int count_exec(void *ctx)
    {
        __u32 key = 0;
        __u64 *count = bpf_map_lookup_elem(&exec_count, &key);
        if (count)
            __sync_fetch_and_add(count, 1);
        return 0;
    }

    char LICENSE[] SEC("license") = "GPL";
  C
  create_once(File.join(target, "Makefile"), <<~MAKE)
    CLANG ?= clang
    MULTIARCH ?= $(shell $(CC) -print-multiarch)
    MELOCORE ?= melocore
    OBJECT = build/#{name}.bpf.o

    .PHONY: generate
    generate: $(OBJECT)
    \t"$(MELOCORE)" gen $(OBJECT)

    $(OBJECT): src/#{name}.bpf.c
    \tmkdir -p build
    \t$(CLANG) -O2 -g -fdebug-compilation-dir=. -target bpfel $(if $(MULTIARCH),-I/usr/include/$(MULTIARCH)) -c $< -o $@
  MAKE
end
