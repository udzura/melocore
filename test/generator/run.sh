#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
spin build
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
multiarch=${MULTIARCH-$("${CC:-cc}" -print-multiarch)}
includes=()
if [[ -n $multiarch ]]; then includes+=("-I/usr/include/$multiarch"); fi

cli="$PWD/build/bin/melocore"

# A standalone CLI pins the matching runtime tag for both project types.
mkdir -p "$work/dist/bin"
cp "$cli" "$work/dist/bin/melocore"
version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' spin.toml)
test -n "$version"
runtime="melocore = { git = \"https://github.com/udzura/melocore.git\", ref = \"v$version\" }"
"$work/dist/bin/melocore" init "$work/standalone"
grep -Fxq "$runtime" "$work/standalone/spin.toml"
"$work/dist/bin/melocore" init --fluxpinel "$work/standalone_flux"
grep -Fxq "$runtime" "$work/standalone_flux/spin.toml"
test ! -e "$work/standalone/rules.rb"
if grep -Fq '[fluxpinel]' "$work/standalone/spin.toml"; then exit 1; fi

# The interpreter is opt-in. The manifest, launcher and rules belong to the user.
expect_init_error() {
    if (cd "$work" && "$cli" init "$@" 2>error); then exit 1; fi
    grep -Fq 'usage: melocore init' "$work/error"
}
expect_init_error --fluxpinel
expect_init_error --fluxpinel --fluxpinel
expect_init_error --unknown starter
expect_init_error starter extra
"$cli" init --fluxpinel "$work/flux_app"
(
    cd "$work/flux_app"
    grep -Fxq '[fluxpinel]' spin.toml
    grep -Fxq 'native_root = "generated/flux_app.rb"' spin.toml
    grep -Fxq 'on_stale = "build"' spin.toml
    for file in spin.toml bin/flux_app.rb rules.rb; do
        printf '\n# Local edits\n' >> "$file"
    done
    sha256sum spin.toml bin/flux_app.rb rules.rb > "$work/flux.sha256"
    "$cli" init . --fluxpinel
    make generate MELOCORE="$cli"
    sha256sum -c "$work/flux.sha256"
)

# Initialize once, then regenerate after a user edit to the BPF source.
project="$work/starter"
"$cli" init "$project"
(
    cd "$project"
    test ! -e generated
    grep -Fxq '# [objects.starter]' melocore.toml
    grep -Fxq '# skip_maps = []' melocore.toml
    make generate MELOCORE="$cli"
    spin build
    sed -i 's/__uint(max_entries, 1)/__uint(max_entries, 2)/' src/starter.bpf.c
    printf '\n# User configuration\n' >> spin.toml
    sed -i 's/^# \(\[objects\.\|skip_maps\)/\1/' melocore.toml
    printf '\n# User code\n' >> bin/starter.rb
    sha256sum src/starter.bpf.c spin.toml melocore.toml bin/starter.rb Makefile .gitignore > "$work/owned.sha256"
    "$cli" init .
    make generate MELOCORE="$cli"
    grep -Fq 'MelocoreArrayMap.new(@session, "exec_count", 2)' generated/starter.rb
    sha256sum -c "$work/owned.sha256"
)

for source in test/generator/*.bpf.c; do
    name=$(basename "$source" .bpf.c)
    elf="$work/$name.bpf.o"
    app="$work/$name"
    echo "Testing $name"
    "${CLANG:-clang}" -target bpfel -O2 -g "${includes[@]}" -c "$source" -o "$elf"

    if [[ -f test/generator/$name.error ]]; then
        if build/bin/melocore gen "$elf" --out "$app" 2>"$work/stderr"; then
            echo "Expected generation to fail for $name" >&2
            exit 1
        fi
        diff -u "test/generator/$name.error" "$work/stderr"
        continue
    fi

    build/bin/melocore gen "$elf" --out "$app"
    test ! -e "$app/bin"
    test ! -e "$app/src"
    test ! -e "$app/spin.toml"
    digest=$(sha256sum "$elf" | cut -d' ' -f1)
    sed "s/@ELF_SHA256@/$digest/g" "test/generator/$name.rb.in" > "$work/expected.rb"
    diff -u "$work/expected.rb" "$app/generated/$name.rb"

    # Read the generated constant through Spinel, including any embedded NULs.
    IFS=_ read -ra words <<< "$name"
    class_name=""
    for word in "${words[@]}"; do class_name+="${word^}"; done
    cat > "$app/check_elf.rb" <<RUBY
require_relative "generated/$name"

abort "Embedded ELF differs from $name.bpf.o" unless ${class_name}Elf::BYTES == File.binread(ARGV.fetch(0))
RUBY
    spinel -I "$PWD" -E "$app/check_elf.rb" "$elf"
done

# Skipped maps still supply BTF types for configured ring buffers.
"${CLANG:-clang}" -target bpfel -O2 -g "${includes[@]}" -c test/integration/records.bpf.c -o "$work/records.bpf.o"
"$work/dist/bin/melocore" gen "$work/records.bpf.o" --config test/integration/melocore.toml \
    --skip-map inflight --skip-map latest --out "$work"
grep -Fxq 'class Records::SyscallState' "$work/generated/records.rb"
if grep -Eq 'def inflight|def latest' "$work/generated/records.rb"; then exit 1; fi

# Run the distributed generator with different working, input and output directories.
cd "$project"
cli="$work/dist/bin/melocore"
cat > melocore.toml <<'TOML'
[objects.ring_events]
skip_maps = [
    "notices", # Keep the other ring buffer.
    'ring_buffer_consume',
]
[objects.wrong_value]
skip_maps = ["small_values"]
TOML
"$cli" gen "$work/wrong_value.bpf.o" --out "$work/configured"
elf="$work/ring_events.bpf.o"
skeleton="$work/configured/generated/ring_events.rb"
"$cli" gen "$elf" --out "$work/configured"
grep -Fq 'def events' "$skeleton"
if grep -Eq 'notices|ring_buffer_consume' "$skeleton"; then exit 1; fi
diff -r "$work/ring_events/generated/embedded/ring_events" "$work/configured/generated/embedded/ring_events"

printf '[objects.ring_events]\nskip_maps = ["events"]\n' > override.toml
"$cli" gen --config override.toml "$elf" --out "$work/configured" --skip-map notices
grep -Fq 'def ring_buffer_consume' "$skeleton"
if grep -Eq 'def events|def notices|MelocoreRingBufferMaps' "$skeleton"; then exit 1; fi
"$cli" gen "$elf" --out "$work/configured" --skip-map events --skip-map notices
if grep -Eq 'def events|def notices|ring_buffer_consume' "$skeleton"; then exit 1; fi

cp "$skeleton" "$work/before.rb"
expect_error() {
    local message=$1
    shift
    if "$cli" gen "$elf" --out "$work/configured" "$@" 2>"$work/stderr"; then
        echo "Expected error: $message" >&2
        exit 1
    fi
    grep -Fq "$message" "$work/stderr" || { cat "$work/stderr" >&2; exit 1; }
    cmp "$work/before.rb" "$skeleton"
}
expect_error 'missing.toml' --config missing.toml
expect_error 'unknown map(s) to skip: Notices' --skip-map Notices
printf '[objects.ring_events]\nskip_map = []\n' > melocore.toml
expect_error 'melocore.toml:2: unknown key'
printf '[objects.ring_events]\nskip_maps = [1]\n' > melocore.toml
expect_error 'melocore.toml:2: expected a quoted map name'
printf '[objects.ring_events.ring_buffers]\nevents = "absent"\n' > melocore.toml
expect_error 'struct absent *absent_type __attribute__((used))'
printf '[objects.ring_events.ring_buffers]\nmissing = "event"\n' > melocore.toml
expect_error 'unknown ring buffer(s): missing'
printf '[objects.ring_events.ring_buffers]\nring_buffer_consume = "event"\n' > melocore.toml
expect_error 'expected a ring buffer map'
printf '[objects.ring_events.ring_buffers]\nevents = "a"\nevents = "b"\n' > melocore.toml
expect_error 'melocore.toml:3: duplicate events'
