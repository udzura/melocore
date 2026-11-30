#!/usr/bin/env -S spinel -E
require_relative "../melocore/project"
require_relative "../melocore/generate"

usage = "usage: melocore init DIR\n       melocore gen NAME.bpf.o [--out DIR]"
begin
  case ARGV[0]
  when "init"
    abort usage unless ARGV.size == 2
    init_project(ARGV[1])
  when "gen"
    abort usage unless ARGV.size == 2 || (ARGV.size == 4 && ARGV[2] == "--out")
    generate(ARGV[1], ARGV.fetch(3, "."))
  else
    abort usage
  end
rescue StandardError => e
  abort "melocore: #{e.message}"
end
