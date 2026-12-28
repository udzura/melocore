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

cli="$PWD/build/bin/melocore"
"$cli" init --fluxpinel "$work/records"
cp test/integration/records.bpf.c "$work/records/src/"
cp test/integration/melocore.toml "$work/records/"
"$cli" init --fluxpinel "$work/starter"
for project in records starter; do
    (
        cd "$work/$project"
        make generate MELOCORE="$cli"
        xpin check
        xpin build --executables
    )
done

"$work/records/build/xpin/fluxpinel" test/fluxpinel/open.rb
echo 'on_event :notices' > "$work/other.rb"
if "$work/records/build/xpin/bin/records" "$work/other.rb" 2>"$work/error"; then exit 1; fi
grep -F 'other.rb:1' "$work/error"
grep -F 'on_event requires a block' "$work/error"

if [[ ${1:-} == --integration ]]; then
    sudo timeout 30 "$work/exec_count_flux" examples/exec_count_flux/rules.rb | grep -Fx 'execs=1'
    sudo timeout 30 examples/exec_count_flux/build/xpin/fluxpinel examples/exec_count/test/lifecycle.rb
    sudo timeout 30 "$work/records/build/xpin/bin/records" test/fluxpinel/records.rb
    sudo timeout 30 "$work/records/build/xpin/bin/records" test/fluxpinel/poll.rb | grep -Fx -- '-3'
    sudo timeout 30 "$work/starter/build/xpin/bin/starter" "$work/starter/rules.rb" | grep -Ex '[0-9]+'
fi
