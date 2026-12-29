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

# Both examples check the syscall results while attached and after detach.
for example in fmod_ret lsm_file_open; do
    (cd "examples/$example" && make generate && spin build)
    if [[ $example == lsm_file_open ]] && ! sudo grep -qw bpf /sys/kernel/security/lsm; then
        echo "Skipping lsm_file_open: BPF LSM is not active"
        continue
    fi
    sudo timeout 30 "examples/$example/build/bin/$example"
done

# HID-BPF needs a writable struct_ops initial value and a virtual HID device.
if [[ -c /dev/uhid ]] && pkg-config --atleast-version=1.5 libbpf &&
    grep -aqw hid_bpf_ops /sys/kernel/btf/vmlinux; then
    (cd examples/hid_trace && make generate && spin build)
    sudo timeout 30 examples/hid_trace/build/bin/hid_trace
else
    echo "Skipping hid_trace: requires UHID, HID-BPF and libbpf 1.5+"
fi

# Build and run the standalone probe and ring buffer fixtures.
multiarch=${MULTIARCH-$("${CC:-cc}" -print-multiarch)}
includes=()
if [[ -n $multiarch ]]; then includes+=("-I/usr/include/$multiarch"); fi
for source in test/generator/{read_probes,ring_events,tcx_mixed}.bpf.c test/integration/records.bpf.c; do
    name=$(basename "$source" .bpf.c)
    "${CLANG:-clang}" -target bpfel -O2 -g "${includes[@]}" -c "$source" -o "$work/$name.bpf.o"
    build/bin/melocore gen "$work/$name.bpf.o" --config test/integration/melocore.toml --out "$work"
    cp "test/integration/$name.rb" "$work"
    spinel -I . "$work/$name.rb" -o "$work/check_$name"
    if [[ $name == tcx_mixed ]]; then
        sudo timeout 30 unshare --net "$work/check_$name"
    else
        sudo timeout 30 "$work/check_$name"
    fi
done

for example in ping_count dns_queries; do
    (cd "examples/$example" && make generate && spin build)
done
sudo timeout 30 unshare --net python3 test/integration/tcx_examples.py
