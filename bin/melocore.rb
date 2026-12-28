#!/usr/bin/env -S spinel -E
require_relative "../melocore/project"
require_relative "../melocore/generate"

usage = "usage: melocore init [--fluxpinel] DIR\n       melocore gen NAME.bpf.o [--out DIR] [--config PATH] [--skip-map NAME]..."
begin
  case ARGV[0]
  when "init"
    args = ARGV.drop(1)
    fluxpinel = args.include?("--fluxpinel")
    abort usage unless args.size == (fluxpinel ? 2 : 1)
    target = args[0] == "--fluxpinel" ? args[1] : args[0]
    abort usage if target.empty? || target.start_with?("--")
    init_project(target, fluxpinel: fluxpinel)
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
