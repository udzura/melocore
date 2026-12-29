# Melocore

English | [日本語](README.ja.md)

Melocore generates Ruby skeletons for Spinel from CO-RE BPF ELF objects. Write the kernel program in C, then configure it and read its results from Ruby.

```ruby
ExecCount.run(parent_tgid: Process.pid) do |bpf|
  system("/usr/bin/true")
  puts bpf.maps.exec_count[0]
end
```

## Run the exec counter

The example requires 64-bit little-endian Linux with kernel BTF, the libbpf 1.x runtime and development files, Spinel, and a C compiler. To generate the skeleton from the BPF source, you also need Clang with the BPF target and Linux and libbpf headers. The prototype was tested on Linux/aarch64 with libbpf 1.8 and Spinel at commit `35e811f21`.

From the repository root, run the following commands. The `PATH` line selects the Spinel installation on the development VM.

```sh
export PATH="$HOME/.local/opt/melocore-spinel/bin:$PATH"
cd examples/exec_count
make generate
spin build
sudo ./build/bin/exec_count
```

With no arguments or with `true`, the counter starts `/usr/bin/true` once as a child process and prints `1`. Use `all` to count successful execs across the machine for a given number of seconds. The duration must be a positive integer and defaults to five seconds.

```sh
sudo ./build/bin/exec_count true
sudo ./build/bin/exec_count all 10
```

Both modes attach to the `sched_process_exec` tracepoint. The `true` mode filters by parent TGID, using the Ruby process's PID. The `all` mode includes every parent TGID.

## Run external Ruby rules with Fluxpinel

[exec_count_flux](examples/exec_count_flux) shares the counter's C program and generated skeleton. [Fluxpinel](https://github.com/matz/spinel/tree/master/fluxpinel) compiles that skeleton and its Melocore dependencies to native code. Its interpreter runs the launcher and reads [rules.rb](examples/exec_count_flux/rules.rb) on each invocation.

Build from a Spinel Git checkout with Ruby and the libffi development files installed. The commands below use `SPINEL_DIR` for the absolute path to that checkout. The tested revision is `c5d85a58333fb124f2959b125a7b4133798e12b3`.

```sh
make -C "$SPINEL_DIR" deps
make -C "$SPINEL_DIR" fluxpinel
export PATH="$SPINEL_DIR/bin:$PATH:$SPINEL_DIR/fluxpinel/build"
cd examples/exec_count_flux
make generate
xpin check
xpin build --executables
sudo ./build/xpin/bin/exec_count_flux rules.rb
```

**Only run trusted rules.** The file executes arbitrary Ruby with the privileges of the process. This example prints `execs=1`. Edit the report and run the same binary again.

```ruby
parent_tgid Process.pid
report do |counts|
  system("/usr/bin/true")
  puts "execs=#{counts[0]}"
end
```

The `[fluxpinel]` section of [spin.toml](examples/exec_count_flux/spin.toml) sets `native_root` to the generated Ruby file. Keep `on_stale = "build"` so `xpin run` waits for native code. The interpreter alone cannot pass `IO::Buffer` to libbpf. Rebuild the executable after changing the launcher or regenerating the skeleton. Deployment needs the binary, the external rules and shared libraries including libbpf and libffi.

From the repository root, `test/fluxpinel/run.sh` checks the packaged launcher, configuration before load and cleanup on exceptions without BPF privileges. Add `--integration` to run the counter, lifecycle and ring buffer checks under sudo on a kernel with BTF.

## Generate and regenerate a skeleton

The generator is a Spinel executable that reads ELF and BTF data through libbpf. Build it once with `spin build` and distribute `build/bin/melocore` to Linux systems with a compatible architecture, libc, and libbpf 1.x. Generation runs entirely inside the executable. Building the generated application requires Spinel.

From the repository root, build the CLI and initialize a project once. Use a snake_case directory name. In an existing project directory, you can also run `melocore init .`.

```sh
spin build
export PATH="$PWD/build/bin:$PATH"
melocore init spike/example
cd spike/example
make generate
spin build
```

`init` creates `spin.toml`, `melocore.toml`, `bin/example.rb`, `src/example.bpf.c`, a Makefile, and a Git ignore file. Existing files are preserved. After editing the BPF source, repeat `make generate` and `spin build`. The Makefile compiles the C source and calls `melocore gen build/example.bpf.o`. With a prebuilt object you can also run `melocore gen path/to/example.bpf.o --out DIR` directly. The output directory defaults to the current directory. `gen` writes only under `generated/`. It also works in projects with their own build system.

When initializing a project, a CLI built in the checkout creates a local path dependency on the Melocore runtime. A standalone CLI writes the project's Git URL and `ref = "v0.4.0"` to the new application's `spin.toml`. Spin resolves this dependency when it builds the application. To run the example with a distributed generator, use `make generate MELOCORE=/path/to/melocore`.

The generator opens the ELF object with libbpf and uses its BTF metadata to read map names, element types, array lengths, variable names, and the offsets that the loader resolves for `.rodata` fields. The generated application calls libbpf through Spinel FFI. For the exec counter, the generator writes two Ruby files:

- `generated/exec_count.rb` defines `ExecCount.open`, `ExecCount.run`, and the accessors for maps and configuration fields.
- `generated/embedded/exec_count/<sha256>.rb` holds the ELF bytes as a Ruby binary string. Git ignores this file. The first `make generate` creates it.

The generator writes the embedded bytes first, then replaces the skeleton with one that references that file. Regeneration preserves your edits to `bin/*.rb` and `spin.toml`. When you run `spin build`, Spinel embeds the ELF in the executable. At runtime, libbpf opens it with `bpf_object__open_mem`. You can ship the executable on its own to a system with a compatible Linux kernel and libbpf.

After editing the example's BPF source, run `make generate` and then `spin build` in the example directory, just as for the first build.

### Start a Fluxpinel project

With the CLI and `xpin` on your path, create a project with a separate rules file.

```sh
melocore init --fluxpinel spike/counter
cd spike/counter
make generate
xpin build --executables
sudo ./build/xpin/bin/counter rules.rb
```

The generated `rules.rb` uses `report do |bpf|` to receive the attached session. It counts all execs for one second. You can pass any trusted rules file on the command line. When your BPF program has configuration fields, use `configure` to pass keywords to the generated `run` method, for example `configure target_tgid: Process.pid` for a `target_tgid` field. The starter has no such field.

Use the flag when creating the project. Repeating `init` preserves existing files, including the manifest, launcher and rules. To adapt an existing project, update its manifest and launcher explicitly.

### Handle typed events in a rules file

For a ring buffer declared in `[objects.NAME.ring_buffers]`, pass its generated Ruby accessor to `on_event`. The block receives a decoded record. The last block registered for each map wins.

```ruby
configure interface: "lo"
on_event :events do |event|
  puts event.captured if event.version == 4
end
```

The launcher polls until interrupted. If you define `report`, the launcher registers the handlers first and runs your block once. Call `bpf.maps.ring_buffer_poll(100)` or `bpf.maps.ring_buffer_consume` in that block to control delivery, as in [the records test](test/fluxpinel/records.rb). With the v0.4.0 runtime, `ring_buffer_consume` returns the number of records delivered across all registered rings under Fluxpinel.

Try [the DNS rules](examples/dns_queries/flux_rules.rb) on a TCX-capable kernel. The example prints IPv4 DNS queries on loopback. Set `INTERFACE` to monitor another interface. Edit the rules and restart the same binary to change the filter.

```sh
cd examples/dns_queries
make fluxpinel
sudo ./build/dns_queries/build/xpin/bin/dns_queries flux_rules.rb
```

## Keep maps private to BPF

`melocore init` creates a `melocore.toml` with a commented-out table for your project. Uncomment the table and `skip_maps` to list maps used only by BPF, such as a hash with struct values. You can also create this optional file by hand.

```toml
[objects.tracer]
skip_maps = ["inflight", "scratch"]

[objects.profiler]
skip_maps = ["stacks"]
```

`melocore gen build/tracer.bpf.o` reads `melocore.toml` in the current directory and selects `[objects.tracer]`. The generator skips Ruby name and type checks and omits accessors for the listed maps. The embedded ELF still contains every map for libbpf to load.

Use `--config PATH` to select a different file. `--out` controls only the output directory. Each `--skip-map NAME` adds a name to the selected list and also works without a configuration file.

```sh
melocore gen build/tracer.bpf.o --config config/tracing.toml --out app \
  --skip-map debug_counts --skip-map samples
```

The generator accepts `[objects.NAME]` with a `skip_maps` array and `[objects.NAME.ring_buffers]` with struct names. Quote names in values using single or double quotes without escapes. Comments, multiline arrays and trailing commas are supported. Use exact, case-sensitive BPF map names. Unknown keys, missing maps in the selected object and missing explicit config files are errors.

## Control loading and attachment

```ruby
ExecCount.open do |bpf|
  bpf.rodata.parent_tgid = Process.pid
  bpf.load!
  bpf.maps.exec_count[0] = 10
  bpf.attach!
  system("/usr/bin/true")
  puts bpf.maps.exec_count[0]
end
```

Omitting a keyword argument to `run` preserves the initial value from the BPF program. `open` yields before loading, so you can set configuration fields before `load!` and access maps after it. Operations performed out of order and access after `close` raise `Melocore::StateError`. You can call `close` more than once.

The prototype supports programs that libbpf can attach with `bpf_program__attach`, HID-BPF `struct_ops`, TCX ingress and egress programs, `u32` fields in `.rodata`, array and hash maps with `u32` keys and `u64` or struct values, and ring buffer maps. Use lowercase snake_case names for Ruby accessors. The generator reports unsupported user-defined maps and `.rodata` types as errors.

## Count execs by UID

Build the `examples/exec_by_uid` project with `make generate && spin build`. Run `sudo ./build/bin/exec_by_uid` to observe five seconds of exec events and print the count for each UID.

```ruby
ExecByUid.run do |bpf|
  sleep 5
  bpf.maps.exec_by_uid.each_pair do |uid, count|
    puts "uid=#{uid} execs=#{count}"
  end
end
```

For a `HASH<u32, u64>`, `map[key]` returns the value or `nil` for a missing key. `map[key] = value` inserts or replaces an entry. `map.delete(key)` returns the removed value or `nil`. Other kernel errors raise an exception. Block-form `each_pair` yields each observed key at most once, in kernel iteration order. Concurrent changes can affect values or cause keys to be missed.

## Poll a ring buffer

Declare a `BPF_MAP_TYPE_RINGBUF` map in C and emit one record per event. For a map named `events`, the generated accessor exposes `poll` and `each_record` after `load!`. The producer defines the record layout. Ruby receives an owned binary String per record, including embedded NUL bytes.

```ruby
events = bpf.maps.events
count = events.poll(timeout_ms: 250) do |bytes|
  puts bytes.unpack1("H*")
end
puts "#{count} records"
```

`poll` waits up to the timeout for the first record, yields available records in order, and returns the number yielded. An empty poll returns `0`. The default wait is 100 ms. Use `timeout_ms: 0` to check immediately. For continuous observation, use `events.each_record { |bytes| ... }`. A block can `break` or raise and a later poll can receive the remaining records. Closing the BPF session releases the reader.

To wait on multiple ring buffers, register a block on each map after loading. Call `ring_buffer_poll` or `ring_buffer_consume` on `bpf.maps`. The registrations last for the session, so fetching `bpf.maps` again sees the same handlers.

```ruby
bpf.maps.events.open_ring_buffer  { |bytes| handle_event(bytes) }
bpf.maps.notices.open_ring_buffer { |bytes| handle_notice(bytes) }

count = bpf.maps.ring_buffer_poll(100)  # Wait up to 100 ms for any registered map.
count = bpf.maps.ring_buffer_consume    # Drain available records without waiting.
```

Both calls return the total number delivered, including `0` for an empty read. `ring_buffer_poll(0)` checks readiness immediately. With no argument or `-1`, it waits indefinitely. Each map has one handler, which a later `open_ring_buffer` can replace. Exceptions propagate to the caller and later records remain available. Calling either collection method with no registered map raises `Melocore::StateError`. Regenerate existing ring buffer skeletons with `make generate` to expose the collection methods. If a BPF map has the same name as either method, its generated accessor gains a `map_` prefix (repeated if needed).

The [BPF fixture](test/generator/ring_events.bpf.c) emits binary records to two maps on different syscalls. The [Ruby integration test](test/integration/ring_events.rb) shows both polling modes.

## Use C structs in maps and ring buffers

For a `u32`-keyed HASH or ARRAY declared with `__type(value, struct syscall_state)`, Melocore discovers the layout from the object's BTF. In `tracer.bpf.o`, this definition generates `Tracer::SyscallState`.

```c
struct syscall_state {
    __u32 tid;
    __s64 ret;
    __u64 args[6];
    char comm[16];
};
```

`map[key]` returns an immutable snapshot. HASH also supports `each_pair` and `delete` with the same value type. A missing hash key returns `nil`.

```ruby
inflight = bpf.maps.inflight
inflight[tid] = Tracer::SyscallState.new(tid: tid, comm: "worker".ljust(16, "\0"))
state = inflight[tid]
inflight[tid] = state.with(ret: -2)
```

`new` zero-fills omitted fields and padding. `with` copies the snapshot, preserving omitted fields and padding. A keyword set to `nil` acts like an omitted field. Integers must fit the C type, arrays must have the declared element count and binary strings must have the declared byte length. The member name `with` is reserved.

Only `map[key] = value` writes to the kernel. It requires the generated struct type and replaces the entire value. A read followed by a write can overwrite concurrent BPF updates to any field.

A ring buffer can use the same class. In `melocore.toml`, map its BPF name to the struct tag, then regenerate.

```toml
[objects.tracer.ring_buffers]
events = "syscall_state"
```

```ruby
Tracer.run(target_tgid: pid) do |bpf|
  state = bpf.maps.inflight[tid]
  puts state.args[0] if state

  bpf.maps.events.typed.open_ring_buffer do |event|
    puts "tid=#{event.tid} ret=#{event.ret}"
  end
  loop { bpf.maps.ring_buffer_poll(100) }
end
```

Use `.typed` with `each_record`, `poll` or `open_ring_buffer`. Omitting it yields binary strings. Both views share the reader and its single registration. Each typed record must match the struct size, including padding. A mismatch consumes that record and raises `Melocore::RecordSizeError` with the map name and both sizes. Later records remain available.

Fields are decoded on access using BTF offsets. Supported fields are signed and unsigned 8-, 16-, 32- and 64-bit integers and one-dimensional fixed arrays of them. Arrays of plain `char` or unsigned bytes return binary strings including NULs. Other arrays return integers in a Ruby array. Use snake_case struct tags and member names. The generator rejects unsupported layouts, including pointers, nested structs, bitfields and flexible arrays.

A skipped map can still supply the struct's BTF. For a ring-only type that Clang omits even with `-g`, add a file-scope declaration such as `struct syscall_state *syscall_state_type __attribute__((used));`. This adds a pointer to `.bss`. See the [DNS logger](examples/dns_queries).

To use struct accessors in an existing project, update the Melocore Git dependency in `spin.toml` to `ref = "v0.4.0"` and regenerate the skeleton with the matching CLI.

## Attach to a kernel function

Use `SEC("kprobe/vfs_read")` and `SEC("kretprobe/vfs_read")` in C to select a fixed function's entry and return. The generated Ruby class attaches both programs with `run`, or explicitly with `load!` and `attach!`. The running kernel must support kprobes and allow probing the named symbol. The [paired probe fixture](test/generator/read_probes.bpf.c) filters by TGID and counts each hook separately.

### Read function arguments and return values with fentry/fexit

The [read_bytes example](examples/read_bytes/src/read_bytes.bpf.c) uses a pair of BPF trampolines on `vfs_read`. At `SEC("fentry/vfs_read")` it sums the requested byte count. At `SEC("fexit/vfs_read")` it sums positive return values and counts errors separately. A short read therefore contributes fewer returned bytes than requested, and EOF contributes zero. The probes filter on the selected process's TGID and read only sizes and return codes.

```sh
cd examples/read_bytes
make generate
spin build
sudo ./build/bin/read_bytes "$$"
```

This observes the invoking shell for five seconds. Pass the PID of a process actively reading data for a more useful sample. The Ruby application uses `ReadBytes.run(target_tgid: pid)`. The target kernel must expose BTF for the function and support attaching BPF trampolines to it. The typed C probe parameters must match the target signature, with the return value in the final parameter of the exit probe.

### Override a return value with fmod_ret

The [fmod_ret example](examples/fmod_ret) attaches to `SEC("fmod_ret/security_task_getpgid")`. Returning zero lets the kernel function run. Returning `-EPERM` skips the function and makes the sample's `Process.getpgid(Process.pid)` raise `Errno::EPERM`. The example checks that the original process group is visible again when the block ends. The kernel must expose BTF for the target and allow return modification on it.

```sh
(cd examples/fmod_ret && make generate && spin build)
sudo examples/fmod_ret/build/bin/fmod_ret
```

## Control file opens with BPF LSM

The [lsm_file_open example](examples/lsm_file_open) uses `SEC("lsm/file_open")` and CO-RE to read `file->f_flags`. It preserves earlier denials and returns `-EACCES` for write-only or read/write opens by the sample process. It opens `/dev/null` to show that read-only opens succeed and write opens succeed again after detach. Enable `CONFIG_BPF_LSM=y` and check that `/sys/kernel/security/lsm` lists `bpf`.

```sh
(cd examples/lsm_file_open && make generate && spin build)
sudo examples/lsm_file_open/build/bin/lsm_file_open
```

Both examples use `run(target_tgid: Process.pid)` to scope the effect to the calling process. libbpf attaches the programs by section name. You can also set `bpf.rodata.target_tgid` inside `open`, then call `load!` and `attach!`. A zero or omitted TGID leaves both examples inactive.

## Trace a virtual joystick with HID-BPF

The [hid_trace example](examples/hid_trace) creates a virtual joystick with [yuuhi v0.1.0](https://github.com/udzura/yuuhi/tree/v0.1.0). It sends three pairs of coordinates and checks the reports received through a BPF ring buffer. The [HID callback](examples/hid_trace/src/hid_trace.bpf.c) copies the joystick's two signed bytes and returns zero to keep processing the original input.

```sh
(cd examples/hid_trace && make generate && spin build)
sudo examples/hid_trace/build/bin/hid_trace
```

```text
Tracing Yuuhi joystick hid_id=16
sent=[3, -2] traced=[3, -2]
sent=[50, -30] traced=[50, -30]
sent=[0, 0] traced=[0, 0]
```

The device ID varies. Run on Linux with UHID (`/dev/uhid`), HID-BPF `struct hid_bpf_ops` in kernel BTF, and libbpf 1.5+. Spin fetches yuuhi from GitHub on the first build.

`HidTrace.run(hid_id: stick.hid_id)` sets the device ID before loading and attaches the `.struct_ops.link` map with `bpf_map__attach_struct_ops`. For explicit control, call `load!(hid_id: id)` followed by `attach!` inside `open`. All HID ops maps in the object target that device. The BPF link closes when the inner block exits, then yuuhi destroys the joystick. If a `.rodata` field is named `hid_id`, use `attach_hid_id:` for the device in `run`.

## Observe an interface with TCX

Use `SEC("tcx/ingress")` or `SEC("tcx/egress")` to choose the direction in C. Pass the interface name at runtime with `run(interface: "lo")`, or call `load!` followed by `attach!(interface: "lo")` inside `open`. The name resolves in the current network namespace. All TCX programs in the object attach to that interface. Closing the session releases its BPF links.

TCX applications require a TCX-enabled kernel (upstream Linux 6.6+) and libbpf 1.3.0+. Only skeletons containing TCX programs import the TCX runtime. If `.rodata` already defines `interface`, its keyword keeps its meaning and the generated `run` uses `attach_interface:` for the device.

Build both examples from the repository root:

```sh
(cd examples/ping_count && make generate && spin build)
(cd examples/dns_queries && make generate && spin build)
```

- **Ping counter.** Run `sudo examples/ping_count/build/bin/ping_count lo 10` and, in another terminal, `ping -c 3 127.0.0.1`. On an otherwise idle loopback interface the counter prints `requests=3 replies=3` after ten seconds. It counts incoming IPv4 and IPv6 ICMP echo requests and replies.
- **DNS query logger.** Run `sudo examples/dns_queries/build/bin/dns_queries eth0`, substituting the interface carrying your queries. Use `lo` to see UDP queries to a local stub resolver. The egress program selects UDP destination port 53 and DNS queries. Ruby reads the first question from each ring buffer record and prints lines such as `dst=127.0.0.53 qname=example.org. qtype=1`. Stop with Ctrl-C.

Both observers return `TCX_NEXT` so subsequent filters can run. They handle Ethernet and Linux loopback, up to two VLAN tags, IPv4 options and plain IPv6. They skip IP fragments and IPv6 extension headers. The DNS capture is bounded to the header and first uncompressed question. Records can be lost if the ring buffer fills.

## Test skeleton generation

Run `test/generator/run.sh` on Linux with Spinel, Clang with the BPF target, and the development headers listed above. It compiles each C fixture, runs the generator, compares the generated skeleton with the expected Ruby, and checks the embedded bytes against the compiled object using Spinel. These checks run without BPF privileges.

To cover another map or section, add `test/generator/<name>.bpf.c` and a matching `<name>.rb.in` with the expected skeleton. Use `@ELF_SHA256@` for the digest of the object built during the test. For a rejected input, supply `<name>.error` with the expected diagnostic instead.

## Run the Linux integration tests

Run `test/integration/run.sh` from the repository root. It builds as the current user and invokes the test executables with sudo for BPF access. It checks the exec counter's lifecycle, hash operations and UID aggregation, then issues three reads from the test process and checks that both probes on `vfs_read` observed all three. The trampoline test checks requested bytes, returned bytes, and error counts for a short read, EOF, and a failed read.

The fmod_ret and BPF LSM examples check syscall results during attachment and after cleanup. The suite skips running the LSM example when BPF LSM is inactive.

The TCX integration tests use Python 3, `ip`, `ping` and `unshare --net` to generate IPv4 and IPv6 traffic on an isolated loopback interface.
