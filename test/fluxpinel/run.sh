#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

(
    cd examples/exec_count_flux
    make generate
    xpin check
    xpin build --executables
    cp build/xpin/bin/exec_count_flux "$work/"
)

# Exercise two different files with the same executable outside the checkout.
# Both must fail before loading BPF, including on a privileged test runner.
(
    cd "$work"
    echo 'parent_tgid 1' > rules.rb
    if ./exec_count_flux rules.rb 2>error; then exit 1; fi
    grep -F 'report block required' error
    printf '%s\n' 'parent_tgid -1' 'report { raise "unreachable" }' > rules.rb
    if ./exec_count_flux rules.rb 2>error; then exit 1; fi
    grep -F 'expected u32' error
)

(
    cd test/fluxpinel
    multiarch=${MULTIARCH-$("${CC:-cc}" -print-multiarch)}
    includes=()
    if [[ -n $multiarch ]]; then includes+=("-I/usr/include/$multiarch"); fi
    mkdir -p build
    "${CLANG:-clang}" -target bpfel -O2 -g "${includes[@]}" -c ../integration/records.bpf.c -o build/records.bpf.o
    ../../build/bin/melocore gen build/records.bpf.o --config ../integration/melocore.toml --out build
    xpin check
    xpin build
    build/xpin/fluxpinel open.rb
)

cli="$PWD/build/bin/melocore"
"$cli" init --fluxpinel "$work/starter"
(
    cd "$work/starter"
    make generate MELOCORE="$cli"
    xpin check
    xpin build --executables
    echo 'raise "external rule"' > other.rb
    if build/xpin/bin/starter other.rb 2>error; then exit 1; fi
    grep -F 'other.rb:1' error
    grep -F 'external rule' error
)

if [[ ${1:-} == --integration ]]; then
    sudo timeout 30 "$work/exec_count_flux" examples/exec_count_flux/rules.rb | grep -Fx 'execs=1'
    sudo timeout 30 examples/exec_count_flux/build/xpin/fluxpinel examples/exec_count/test/lifecycle.rb
    sudo timeout 30 test/fluxpinel/build/xpin/fluxpinel test/fluxpinel/records.rb
    sudo timeout 30 "$work/starter/build/xpin/bin/starter" "$work/starter/rules.rb" | grep -Ex '[0-9]+'
fi
