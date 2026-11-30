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

# Verify fixed entry and return probes against the running kernel.
multiarch=${MULTIARCH-$("${CC:-cc}" -print-multiarch)}
includes=()
if [[ -n $multiarch ]]; then includes+=("-I/usr/include/$multiarch"); fi
"${CLANG:-clang}" -target bpfel -O2 -g "${includes[@]}" -c test/generator/read_probes.bpf.c -o "$work/read_probes.bpf.o"
build/bin/melocore gen "$work/read_probes.bpf.o" --out "$work"
cp test/integration/read_probes.rb "$work"
spinel -I . "$work/read_probes.rb" -o "$work/check_probes"
sudo "$work/check_probes"
