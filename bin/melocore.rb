#!/usr/bin/env -S spinel -E
require_relative "../melocore/project"
require_relative "../melocore/generate"

usage = "usage: melocore init DIR\n       melocore gen NAME.bpf.o [--out DIR] [--config PATH] [--skip-map NAME]..."
begin
  case ARGV[0]
  when "init"
    abort usage unless ARGV.size == 2
    init_project(ARGV[1])
  when "gen"
    args = ARGV.drop(1)
    source = nil
    out = nil
    config = nil
    skipped = []
    until args.empty?
      arg = args.shift
      unless arg.start_with?("--")
        abort usage if source
        source = arg
        next
      end
      value = args.shift
      abort usage if value.nil? || value.empty? || value.start_with?("--")
      case arg
      when "--out"
        abort usage if out
        out = value
      when "--config"
        abort usage if config
        config = value
      when "--skip-map"
        skipped << value
      else
        abort usage
      end
    end
    abort usage unless source
    generate(source, out || ".", config, skipped)
  else
    abort usage
  end
rescue StandardError => e
  abort "melocore: #{e.message}"
end
