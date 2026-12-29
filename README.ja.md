# Melocore

[English](README.md) | 日本語

CO-RE 対応の BPF ELF から Spinel 用の Ruby スケルトンを生成します。カーネル側のプログラムは C、設定と観測は Ruby で書きます。

```ruby
ExecCount.run(parent_tgid: Process.pid) do |bpf|
  system("/usr/bin/true")
  puts bpf.maps.exec_count[0]
end
```

## 同梱のカウンタを動かす

BTF を公開した little-endian の 64 ビット Linux、libbpf 1.x のランタイムと開発用リンクライブラリ、Spinel、C コンパイラを使います。試作は Linux/aarch64、libbpf 1.8、Spinel 35e811f21 のチェックアウトで検証しました。VM 用に用意した Spinel は次の設定で使用できます。

```sh
export PATH="$HOME/.local/opt/melocore-spinel/bin:$PATH"
cd examples/exec_count  # リポジトリ直下から実行
make generate
spin build
sudo ./build/bin/exec_count
```

引数なし、または `true` を指定すると、自分の子プロセスとして `/usr/bin/true` を1回起動し、`1` を出力します。`all` を指定すると、マシン全体で観測期間中に成功した exec の合計を出力します。観測時間は正の整数秒で指定でき、既定は5秒です。

```sh
sudo ./build/bin/exec_count true
sudo ./build/bin/exec_count all 10
```

どちらのモードも `sched_process_exec` にアタッチします。`true` は親 TGID を Ruby プロセスの PID に絞り、`all` はすべての親 TGID を対象にします。

## Fluxpinel で外部の Ruby ルールを実行する

[exec_count_flux](examples/exec_count_flux) は上のカウンタと C ソース、生成スケルトンを共有します。[Fluxpinel](https://github.com/matz/spinel/tree/master/fluxpinel) でスケルトンと依存する Melocore をネイティブコードにコンパイルし、インタプリタで起動用の Ruby と、実行ごとに読み込む [rules.rb](examples/exec_count_flux/rules.rb) を評価します。

Ruby と libffi の開発ファイルを用意し、Spinel の Git チェックアウトからビルドします。`SPINEL_DIR` はその絶対パスです。検証したコミットは `c5d85a58333fb124f2959b125a7b4133798e12b3` です。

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

**信頼できるルールだけを実行してください。** プロセスと同じ権限で任意の Ruby コードが動きます。次の例では `execs=1` と表示します。集計や表示を変えるときは、ルールを編集して同じバイナリを再実行します。

```ruby
parent_tgid Process.pid
report do |counts|
  system("/usr/bin/true")
  puts "execs=#{counts[0]}"
end
```

[spin.toml](examples/exec_count_flux/spin.toml) の `[fluxpinel]` で `native_root` に生成済みの Ruby ファイルを指定します。インタプリタ単体では libbpf に `IO::Buffer` を渡せないため、`on_stale = "build"` で `xpin run` がネイティブコードのビルドを待つようにします。起動用の Ruby を変更したときやスケルトンを再生成したときは再ビルドしてください。配布先には実行ファイルと外部ルール、libbpf や libffi などの共有ライブラリが必要です。

リポジトリ直下の `test/fluxpinel/run.sh` は配布用バイナリ、ロード前の設定、例外時の解放を一般ユーザーで検証します。カーネル BTF のある環境で `--integration` を付けると、カウンタ、ライフサイクル、ring buffer の実機テストを sudo で追加実行します。

## 生成と再生成

生成器は Spinel でコンパイルし、FFI から libbpf を直接呼びます。`spin build` で作成した `build/bin/melocore` を、互換性のあるアーキテクチャ、libc、libbpf 1.x を持つ Linux 環境に配布できます。生成処理はこの実行ファイル内で完結します。生成したアプリのビルドには Spinel を使います。

リポジトリ直下で CLI をビルドし、初回に `init` でプロジェクトを作成します。ディレクトリ名には snake_case を使います。既存のプロジェクトディレクトリでは `melocore init .` も使えます。

```sh
spin build
export PATH="$PWD/build/bin:$PATH"
melocore init spike/example
cd spike/example
make generate
spin build
```

`init` は `spin.toml`、`melocore.toml`、`bin/example.rb`、`src/example.bpf.c`、Makefile、`.gitignore` を用意します。既存のファイルは保持します。BPF の C ソースを編集したら、`make generate` と `spin build` を繰り返します。Makefile は C をコンパイルして `melocore gen build/example.bpf.o` を実行します。コンパイル済みのオブジェクトがあれば `melocore gen path/to/example.bpf.o --out DIR` を直接実行できます。出力先の既定はカレントディレクトリです。`gen` の書き込み先は `generated/` 配下だけなので、既存のビルドシステムにも組み込めます。

チェックアウト内でビルドした CLI は、新規アプリの `spin.toml` に Melocore ランタイムへのローカルパスを設定します。単体で配布した CLI はプロジェクトの Git URL と `ref = "v0.4.0"` を設定し、アプリのビルド時に Spin が依存を解決します。同梱例で配布版を使う場合は `make generate MELOCORE=/path/to/melocore` を実行します。

生成器は libbpf で ELF と BTF を開き、map 名、要素型、配列長、変数名、ローダーが解決した .rodata オフセットを読みます。生成したアプリは Spinel FFI から libbpf を呼びます。例では次の 2 ファイルを生成します。

- `generated/exec_count.rb` に `ExecCount.open`、`run`、map と設定のアクセサを生成します。
- `generated/embedded/exec_count/<sha256>.rb` に ELF の全バイトを Ruby のバイナリ文字列として生成します。このファイルは Git の管理対象外で、初回の `make generate` で作成されます。

生成器はバイト列のファイルを先に書き、対応するファイルを読み込むスケルトンに差し替えます。再生成時は編集済みの `bin/*.rb` と `spin.toml` を保持します。`spin build` で ELF が実行ファイルに組み込まれ、実行時には libbpf の `bpf_object__open_mem` で開きます。対応する Linux カーネルと libbpf がある環境には、ビルドした実行ファイルだけを配布できます。

同梱の BPF ソースを編集したら、例のディレクトリで `make generate`、続いて `spin build` を実行します。BPF 対応 Clang と Linux/libbpf ヘッダが必要です。初回もこの手順で BPF ソースから ELF を生成します。

### Fluxpinel 用のプロジェクトを作る

CLI と `xpin` にパスを通し、外部ルール付きのプロジェクトを作成します。

```sh
melocore init --fluxpinel spike/counter
cd spike/counter
make generate
xpin build --executables
sudo ./build/xpin/bin/counter rules.rb
```

生成された `rules.rb` では `report do |bpf|` でアタッチ済みのセッションを受け取り、1秒間のシステム全体の exec を数えます。引数には別の信頼できるルールファイルも指定できます。BPF 側に設定フィールドを追加したら、`configure` で生成された `run` にキーワードを渡せます。例えば `target_tgid` を追加した場合は `configure target_tgid: Process.pid` と書けます。

このオプションは新規作成時に指定します。`init` を再実行しても、既存の設定、起動ファイル、ルールは保持されます。既存プロジェクトに導入する場合は設定と起動ファイルを直接編集してください。

### ルールファイルで型付きイベントを受け取る

`[objects.NAME.ring_buffers]` に登録した ring buffer の Ruby 側のアクセサ名を `on_event` に渡すと、ブロックでデコード済みのレコードを受け取れます。同じ map に複数回指定した場合は最後のブロックが有効です。

```ruby
configure interface: "lo"
on_event :events do |event|
  puts event.captured if event.version == 4
end
```

通常は中断するまでポーリングします。`report` も指定すると、ハンドラを登録した後に `report` のブロックを一度実行します。[レコードのテスト](test/fluxpinel/records.rb) のように、その中で `bpf.maps.ring_buffer_poll(100)` や `bpf.maps.ring_buffer_consume` を呼んでイベントの取得を制御できます。v0.4.0 のランタイムでは、Fluxpinel でも `ring_buffer_consume` が登録済みの全 ring buffer から受け取ったレコードの合計件数を返します。

TCX 対応カーネルでは [DNS のルール](examples/dns_queries/flux_rules.rb) を試せます。標準ではループバックの IPv4 DNS クエリを表示します。別のインターフェースを監視するには `INTERFACE` を指定します。フィルタを変えるにはルールを編集して同じバイナリを再起動します。

```sh
cd examples/dns_queries
make fluxpinel
sudo ./build/dns_queries/build/xpin/bin/dns_queries flux_rules.rb
```

## BPF 側だけで使う map を指定する

`melocore init` はプロジェクト名に合わせた設定例をコメントアウトして `melocore.toml` に書き出します。構造体を値に持つ HASH など、BPF 側だけで使う map があれば、テーブルと `skip_maps` のコメントを外して map 名を列挙します。設定ファイルは任意で、手動でも作成できます。

```toml
[objects.tracer]
skip_maps = ["inflight", "scratch"]

[objects.profiler]
skip_maps = ["stacks"]
```

`melocore gen build/tracer.bpf.o` はカレントディレクトリの `melocore.toml` を読み、`[objects.tracer]` を選びます。指定した map については Ruby 向けの名前・型の検査とアクセサ生成を省きます。埋め込む ELF にはすべての map が残り、libbpf がロードします。

`--config PATH` で別の設定ファイルを選べます。`--out` は出力先だけを決めます。`--skip-map NAME` は設定の一覧に名前を追加します。繰り返し指定でき、設定ファイルなしでも使えます。

```sh
melocore gen build/tracer.bpf.o --config config/tracing.toml --out app \
  --skip-map debug_counts --skip-map samples
```

`[objects.NAME]` に `skip_maps` の配列、`[objects.NAME.ring_buffers]` に構造体名を指定できます。値に使う名前はシングルクォートかダブルクォートで囲み、エスケープなしで記述します。コメント、複数行の配列、末尾のカンマも使えます。BPF 側の map 名は大文字・小文字を含めて完全一致で指定します。未知のキー、選択したオブジェクトに存在しない map、`--config` で指定したファイルが見つからない場合はエラーになります。

## 明示的にロードする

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

`run` のキーワード省略時は BPF 側の初期値を使います。`open` はロード前にブロックを呼びます。設定はロード前、map の読み書きはロード後に行います。順序違反と close 後のアクセスは `Melocore::StateError` になります。`close` は複数回呼べます。

試作の対象は libbpf が `bpf_program__attach` でアタッチできるプログラム、HID-BPF の `struct_ops`、TCX ingress / egress プログラム、u32 の .rodata フィールド、キーが u32 で値が u64 または構造体の ARRAY・HASH map、RINGBUF map です。Ruby アクセサには小文字の snake_case 名を使います。生成器は対象外の通常 map や .rodata 型をエラーとして報告します。

## UID 別に exec を数える

`examples/exec_by_uid` で `make generate && spin build` を実行します。`sudo ./build/bin/exec_by_uid` で5秒間観測し、exec が発生した UID と回数を表示します。

```ruby
ExecByUid.run do |bpf|
  sleep 5
  bpf.maps.exec_by_uid.each_pair do |uid, count|
    puts "uid=#{uid} execs=#{count}"
  end
end
```

`HASH<u32, u64>` の `map[key]` は登録済みの値を返し、キーが存在しないときは `nil` を返します。`map[key] = value` は追加・更新、`map.delete(key)` は削除した値または `nil` を返します。その他のカーネルエラーは例外になります。ブロック付きの `each_pair` は観測したキーをカーネルの列挙順で各1回まで返します。列挙中にも更新されるため、値が変わったり一部のキーが抜けたりすることがあります。

## ring buffer をポーリングする

C 側で `BPF_MAP_TYPE_RINGBUF` の map を宣言し、イベントごとにレコードを書き込みます。map 名が `events` なら、`load!` 後に Ruby 側の `bpf.maps.events` から読み出せます。レコードの形式は BPF 側で決めます。Ruby にはレコードごとに独立したバイナリ文字列が渡り、途中の NUL も保持されます。

```ruby
events = bpf.maps.events
count = events.poll(timeout_ms: 250) do |bytes|
  puts bytes.unpack1("H*")
end
puts "#{count} records"
```

`poll` は最初のレコードを指定時間まで待ち、読み出せるレコードを順にブロックへ渡して件数を返します。空のままタイムアウトすると `0` 件です。待ち時間の既定値は 100 ms で、`timeout_ms: 0` なら即時に確認できます。連続して観測するときは `events.each_record { |bytes| ... }` を使います。ブロックを `break` や例外で抜けた後も、続きのレコードを次のポーリングで読めます。セッションを閉じると読み取り用のリソースも解放されます。

複数の ringbuf を一緒に待つには、ロード後に各 map の `open_ring_buffer` でブロックを登録し、`bpf.maps` に対して `ring_buffer_poll` または `ring_buffer_consume` を呼びます。登録はセッションに紐づくので、`bpf.maps` を呼び直しても同じブロックが使われます。

```ruby
bpf.maps.events.open_ring_buffer  { |bytes| handle_event(bytes) }
bpf.maps.notices.open_ring_buffer { |bytes| handle_notice(bytes) }

count = bpf.maps.ring_buffer_poll(100)  # いずれかの map が読めるまで最大 100 ms 待つ
count = bpf.maps.ring_buffer_consume    # 待たずに各 map の未読レコードを配送する
```

戻り値はブロックに渡した合計件数で、空なら `0` です。`ring_buffer_poll(0)` は即時確認、引数省略または `-1` は無期限待機です。ブロックは map ごとに 1 つで、再登録すると置き換わります。ブロックの例外は呼び出し元に伝わり、後続のレコードは次回読み出せます。登録がない状態でどちらかを呼ぶと `Melocore::StateError` になります。既存プロジェクトでは `make generate` でスケルトンを再生成すると `bpf.maps` の両メソッドを利用できます。BPF map 名がどちらかのメソッド名と重なる場合は、その map のアクセサに `map_` が付きます（重複が解消するまで繰り返します）。

[BPF フィクスチャ](test/generator/ring_events.bpf.c) は対象のシステムコールに応じて 2 つの map にバイナリレコードを送ります。[Ruby の実機テスト](test/integration/ring_events.rb) で両方の読み方を確認できます。

## map と ringbuf で C の構造体を使う

キーが `u32` の HASH・ARRAY で `__type(value, struct syscall_state)` を宣言すると、生成器がオブジェクトの BTF から値の型と配置を読み取ります。`tracer.bpf.o` の次の定義からは `Tracer::SyscallState` が生成されます。

```c
struct syscall_state {
    __u32 tid;
    __s64 ret;
    __u64 args[6];
    char comm[16];
};
```

`map[key]` は取得時点の読み取り専用コピーを返します。HASH の `each_pair` と `delete` でも同じ型の値を取得でき、キーがなければ検索・削除は `nil` を返します。

```ruby
inflight = bpf.maps.inflight
inflight[tid] = Tracer::SyscallState.new(tid: tid, comm: "worker".ljust(16, "\0"))
state = inflight[tid]
inflight[tid] = state.with(ret: -2)
```

`new` は省略したフィールドとパディングをゼロで初期化します。`with` は指定したフィールドを変更したコピーを返し、ほかのフィールドとパディングを保持します。キーワードに `nil` を渡した場合は省略扱いです。整数は C の型の範囲内で、配列の要素数と文字列のバイト長は宣言どおりに指定します。メンバー名 `with` は予約されています。

カーネルに書き込むのは `map[key] = value` を実行したときだけです。生成した構造体クラスの値を渡すと、値全体を置き換えます。読み出しから書き戻しまでの間に BPF が更新したフィールドは、古い値で上書きされる可能性があります。

ringbuf でも同じクラスを使えます。`melocore.toml` に BPF 側の map 名と構造体のタグ名を指定して再生成します。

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

`.typed` は `each_record`、`poll`、`open_ring_buffer` で使えます。省略するとバイナリ文字列を受け取ります。どちらも同じ reader と1件の登録を共有します。レコード長がパディングを含む構造体サイズと違うと、そのレコードを消費し、map 名・期待サイズ・実サイズを含む `Melocore::RecordSizeError` を送出します。後続のレコードは次回読み出せます。

フィールドはアクセス時に BTF のオフセットを使って読み出します。符号付き・符号なしの 8・16・32・64 bit 整数と、その固定長の1次元配列に対応します。`char` と符号なしバイトの配列は NUL を含むバイナリ文字列、ほかの整数配列は Ruby の整数配列を返します。構造体のタグ名とメンバー名には snake_case を使います。ポインタ、入れ子の構造体、ビットフィールド、可変長配列などは生成時にエラーになります。

`skip_maps` に指定した map の値の型も BTF から取得できます。ringbuf 専用の型が `-g` を付けても BTF に残らない場合は、C のファイルスコープに `struct syscall_state *syscall_state_type __attribute__((used));` のような宣言を追加します。`.bss` にポインタ1個分の領域が増えます。[DNS ロガーの例](examples/dns_queries)

既存のプロジェクトで構造体アクセサを使うには、`spin.toml` の Melocore の Git 依存を `ref = "v0.4.0"` に更新し、同じ版の CLI でスケルトンを再生成します。

## 固定のカーネル関数にアタッチする

C 側で `SEC("kprobe/vfs_read")` と `SEC("kretprobe/vfs_read")` を指定すると、生成したクラスの `run` で関数の入口と復帰にアタッチできます。低レベル API の `load!` と `attach!` も利用できます。実行するカーネルが kprobe をサポートし、対象シンボルがプローブ可能であることが必要です。[テスト用の BPF プログラム](test/generator/read_probes.bpf.c) は TGID を絞り、入口と復帰を別々に数えます。

### fentry / fexit で関数の引数と戻り値を読む

[read_bytes の例](examples/read_bytes/src/read_bytes.bpf.c) は、`SEC("fentry/vfs_read")` で要求バイト数を、`SEC("fexit/vfs_read")` で実際に読めたバイト数とエラー回数を集計します。短い read なら実際に読めた分だけを加算し、EOF は 0 バイト、負の戻り値はエラー1回として扱います。対象を TGID で絞り、サイズと戻り値だけを観測します。

```sh
cd examples/read_bytes
make generate
spin build
sudo ./build/bin/read_bytes "$$"
```

この例では呼び出し元のシェルを5秒間観測します。読み込み中のプロセスの PID を渡すと、そのプロセスの集計が得られます。Ruby 側の呼び出しは `ReadBytes.run(target_tgid: pid)` です。実行先には対象関数の BTF と、その関数への BPF trampoline アタッチをサポートするカーネルが必要です。C 側のプローブ引数は対象関数のシグネチャに合わせ、終了プローブでは最後の引数で戻り値を受け取ります。

### fmod_ret で戻り値を変更する

[fmod_ret の例](examples/fmod_ret) は `SEC("fmod_ret/security_task_getpgid")` にアタッチします。BPF プログラムが 0 を返すと元の関数が実行されます。`-EPERM` を返すと元の関数の実行が省略され、サンプル自身の `Process.getpgid(Process.pid)` が `Errno::EPERM` を送出します。ブロックを抜けた後に元のプロセスグループ ID を取得できることも確認します。対象関数の BTF があり、その関数の戻り値の変更をカーネルが許可している必要があります。

```sh
(cd examples/fmod_ret && make generate && spin build)
sudo examples/fmod_ret/build/bin/fmod_ret
```

## BPF LSM でファイルのオープンを制御する

[lsm_file_open の例](examples/lsm_file_open) は `SEC("lsm/file_open")` で CO-RE を使って `file->f_flags` を読みます。先行する BPF LSM プログラムの拒否を引き継ぎ、サンプル自身が書き込み専用または読み書き両用でファイルを開くと `-EACCES` を返します。`/dev/null` を使い、読み取り専用なら開けることと、解除後に書き込み用でも開けることを確認します。`CONFIG_BPF_LSM=y` が必要です。`/sys/kernel/security/lsm` に `bpf` が含まれることを確認してください。

```sh
(cd examples/lsm_file_open && make generate && spin build)
sudo examples/lsm_file_open/build/bin/lsm_file_open
```

どちらの例も `run(target_tgid: Process.pid)` で対象を呼び出し元のプロセスに絞ります。libbpf がセクション名からアタッチ先を決めます。`open` 内で `bpf.rodata.target_tgid` を設定し、`load!`、`attach!` の順に呼ぶこともできます。TGID を省略するか 0 にすると、どちらの例も操作を拒否しません。

## HID-BPF で仮想ジョイスティックの入力を観測する

[hid_trace の例](examples/hid_trace) は [yuuhi v0.1.0](https://github.com/udzura/yuuhi/tree/v0.1.0) で仮想ジョイスティックを作り、3 組の座標を送って BPF の ring buffer から届く値と照合します。[HID コールバック](examples/hid_trace/src/hid_trace.bpf.c) は X、Y の符号付き 2 バイトをコピーし、0 を返して元の入力処理を続けます。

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

デバイス ID は実行ごとに変わります。実行には UHID（`/dev/uhid`）、カーネル BTF に `struct hid_bpf_ops` を持つ HID-BPF 対応カーネル、libbpf 1.5 以降が必要です。初回ビルド時に Spin が GitHub から yuuhi を取得します。

`HidTrace.run(hid_id: stick.hid_id)` はロード前にデバイス ID を設定し、`bpf_map__attach_struct_ops` で `.struct_ops.link` マップをアタッチします。`open` 内で `load!(hid_id: id)`、`attach!` の順に呼ぶこともできます。オブジェクト内の HID 用の全マップが同じデバイスを対象にします。内側のブロックを抜けると BPF リンクが閉じ、続いて yuuhi がジョイスティックを破棄します。`.rodata` に `hid_id` がある場合、`run` でのデバイス指定には `attach_hid_id:` を使います。

## TCX でインタフェースを観測する

方向は C 側の `SEC("tcx/ingress")` または `SEC("tcx/egress")` で指定します。Ruby 側では `run(interface: "lo")`、または `open` 内で `load!` の後に `attach!(interface: "lo")` を呼びます。インタフェース名は実行中のネットワーク名前空間で解決されます。同じオブジェクトの TCX プログラムはすべてそのインタフェースに付き、セッションを閉じると各 BPF link が解放されます。

TCX を使うアプリには対応カーネル（上流 Linux 6.6 以降）と libbpf 1.3.0 以降が必要です。生成器は TCX セクションのある場合にだけ TCX 用ランタイムを読み込むスケルトンを出力します。`.rodata` に `interface` がある場合、その設定には従来どおり `interface:` を使い、観測デバイスは `attach_interface:` で渡します。

リポジトリ直下で両方の例をビルドできます。

```sh
(cd examples/ping_count && make generate && spin build)
(cd examples/dns_queries && make generate && spin build)
```

- **ping カウンタ**。`sudo examples/ping_count/build/bin/ping_count lo 10` を起動し、別の端末で `ping -c 3 127.0.0.1` を実行します。他に ping がなければ、10 秒後に `requests=3 replies=3` と表示します。ingress で IPv4・IPv6 の ICMP Echo Request と Reply を数えます。
- **DNS クエリロガー**。`sudo examples/dns_queries/build/bin/dns_queries eth0` の `eth0` に観測対象のインタフェースを指定します。ローカルのスタブリゾルバへの UDP 問い合わせを見るには `lo` を指定します。egress で宛先 UDP/53 の DNS 問い合わせを抽出し、Ruby が ringbuf から最初の質問を読み、`dst=127.0.0.53 qname=example.org. qtype=1` のように表示します。終了は Ctrl-C です。

どちらも `TCX_NEXT` を返して後続のフィルタに処理を渡します。Ethernet と Linux のループバックに対応し、VLAN タグは 2 段まで、IPv4 はオプション付きにも対応します。IP フラグメントと IPv6 拡張ヘッダ付きパケットはスキップします。DNS はヘッダと先頭の非圧縮の質問に必要な長さまで取り込みます。ringbuf が満杯の間はレコードが欠落することがあります。

## スケルトン生成のテスト

Linux 上で `test/generator/run.sh` を実行します。Spinel、BPF 対応 Clang、上記の開発用ヘッダを使います。各 C フィクスチャをコンパイルして生成 CLI に渡し、生成したスケルトンと期待する Ruby を比較します。さらに Spinel で埋め込みバイト列と元のオブジェクトの一致を確認します。一般ユーザー権限で実行できます。

map や section のケースを追加するには、`test/generator/<name>.bpf.c` と期待するスケルトン `<name>.rb.in` を置きます。`@ELF_SHA256@` はテスト時に生成したオブジェクトのハッシュに置換されます。入力を拒否するケースでは、期待するエラーを `<name>.error` に書きます。

## 実機テスト

リポジトリ直下で `test/integration/run.sh` を実行します。一般ユーザーでビルドし、BPF を使用するテスト実行ファイルだけ sudo で起動します。exec カウンタのライフサイクル、HASH の操作と UID 別の集計を検証し、さらにテストプロセスからの3回の read を `vfs_read` の入口・復帰でそれぞれ観測します。 fentry / fexit のテストでは、短い read・EOF・失敗を発生させて要求バイト数・実際に読めたバイト数・エラー回数を検証します。

fmod_ret と BPF LSM のサンプルでは、アタッチ中と解除後のシステムコールの結果を検証します。BPF LSM が無効な環境では LSM サンプルの実行をスキップします。

TCX の実機テストでは Python 3、`ip`、`ping`、`unshare --net` を使い、独立したネットワーク名前空間のループバックで IPv4・IPv6 の通信を発生させます。
