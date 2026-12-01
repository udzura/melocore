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

# A standalone CLI pins the runtime tag in the new project's manifest.
mkdir -p "$work/dist/bin"
cp "$cli" "$work/dist/bin/melocore"
"$work/dist/bin/melocore" init "$work/standalone"
grep -Fxq 'melocore = { git = "https://github.com/udzura/melocore.git", ref = "v0.2.0" }' "$work/standalone/spin.toml"

# Initialize once, then regenerate after a user edit to the BPF source.
project="$work/starter"
"$cli" init "$project"
(
    cd "$project"
    test ! -e generated
    make generate MELOCORE="$cli"
    spin build
    sed -i 's/__uint(max_entries, 1)/__uint(max_entries, 2)/' src/starter.bpf.c
    printf '\n# User configuration\n' >> spin.toml
    printf '\n# User code\n' >> bin/starter.rb
    sha256sum src/starter.bpf.c spin.toml bin/starter.rb Makefile .gitignore > "$work/owned.sha256"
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
