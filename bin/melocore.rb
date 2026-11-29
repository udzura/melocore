#!/usr/bin/env -S spinel -E
require_relative "../melocore/generate"

abort "usage: melocore gen NAME.bpf.o --out DIR" unless ARGV.size == 4 && ARGV[0] == "gen" && ARGV[2] == "--out"
begin
  generate(ARGV[1], ARGV[3])
rescue StandardError => e
  abort "melocore: #{e.message}"
end
