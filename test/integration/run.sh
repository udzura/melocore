#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for example_test in exec_count/test/lifecycle exec_by_uid/test/hash_map read_bytes/test/trampoline; do
    make -C "examples/${example_test%%/*}" generate
    spinel -I . "examples/$example_test.rb" -o "$work/check_example"
    sudo "$work/check_example"
done

# Build and run the standalone probe and ring buffer fixtures.
multiarch=${MULTIARCH-$("${CC:-cc}" -print-multiarch)}
includes=()
if [[ -n $multiarch ]]; then includes+=("-I/usr/include/$multiarch"); fi
for name in read_probes ring_events; do
    "${CLANG:-clang}" -target bpfel -O2 -g "${includes[@]}" -c "test/generator/$name.bpf.c" -o "$work/$name.bpf.o"
    build/bin/melocore gen "$work/$name.bpf.o" --out "$work"
    cp "test/integration/$name.rb" "$work"
    spinel -I . "$work/$name.rb" -o "$work/check_$name"
    sudo timeout 30 "$work/check_$name"
done
