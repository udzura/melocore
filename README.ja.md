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

`init` は `spin.toml`、`bin/example.rb`、`src/example.bpf.c`、Makefile、`.gitignore` を用意します。既存のファイルは保持します。BPF の C ソースを編集したら、`make generate` と `spin build` を繰り返します。Makefile は C をコンパイルして `melocore gen build/example.bpf.o` を実行します。コンパイル済みのオブジェクトがあれば `melocore gen path/to/example.bpf.o --out DIR` を直接実行できます。出力先の既定はカレントディレクトリです。`gen` の書き込み先は `generated/` 配下だけなので、既存のビルドシステムにも組み込めます。

チェックアウト内でビルドした CLI は、新規アプリの `spin.toml` に Melocore ランタイムへのローカルパスを設定します。単体で配布した CLI はプロジェクトの Git URL を設定し、アプリのビルド時に Spin が依存を解決します。同梱例で配布版を使う場合は `make generate MELOCORE=/path/to/melocore` を実行します。

生成器は libbpf で ELF と BTF を開き、map 名、要素型、配列長、変数名、ローダーが解決した .rodata オフセットを読みます。生成したアプリは Spinel FFI から libbpf を呼びます。例では次の 2 ファイルを生成します。

- `generated/exec_count.rb` に `ExecCount.open`、`run`、map と設定のアクセサを生成します。
- `generated/embedded/exec_count/<sha256>.rb` に ELF の全バイトを Ruby のバイナリ文字列として生成します。このファイルは Git の管理対象外で、初回の `make generate` で作成されます。

生成器はバイト列のファイルを先に書き、対応するファイルを読み込むスケルトンに差し替えます。再生成時は編集済みの `bin/*.rb` と `spin.toml` を保持します。`spin build` で ELF が実行ファイルに組み込まれ、実行時には libbpf の `bpf_object__open_mem` で開きます。対応する Linux カーネルと libbpf がある環境には、ビルドした実行ファイルだけを配布できます。

同梱の BPF ソースを編集したら、例のディレクトリで `make generate`、続いて `spin build` を実行します。BPF 対応 Clang と Linux/libbpf ヘッダが必要です。初回もこの手順で BPF ソースから ELF を生成します。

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

試作の対象は libbpf が `bpf_program__attach` でアタッチできるプログラム、u32 の .rodata フィールド、u32 キーと u64 値の ARRAY map です。Ruby アクセサには小文字の snake_case 名を使います。生成器は対象外の通常 map や .rodata 型をエラーとして報告します。

## スケルトン生成のテスト

Linux 上で `test/generator/run.sh` を実行します。Spinel、BPF 対応 Clang、上記の開発用ヘッダを使います。各 C フィクスチャをコンパイルして生成 CLI に渡し、生成したスケルトンと期待する Ruby を比較します。さらに Spinel で埋め込みバイト列と元のオブジェクトの一致を確認します。一般ユーザー権限で実行できます。

map や section のケースを追加するには、`test/generator/<name>.bpf.c` と期待するスケルトン `<name>.rb.in` を置きます。`@ELF_SHA256@` はテスト時に生成したオブジェクトのハッシュに置換されます。入力を拒否するケースでは、期待するエラーを `<name>.error` に書きます。

## 実機テスト

リポジトリ直下から実行します。親 TGID による絞り込み、u64 の読み書き、close 後の map アクセス、ブロック内の例外発生時の FD 解放を検証します。

```sh
make -C examples/exec_count generate
mkdir -p build
spinel -I . examples/exec_count/test/lifecycle.rb -o build/lifecycle
sudo ./build/lifecycle
```
