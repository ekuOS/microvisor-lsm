# Rust LSM オーバーレイ

[Linux stable v7.3.6](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v7.3.6)
向けの組み込み LSM の例。`rust/kernel/lsm.rs` が提供する `SyslogPolicy` を実装し、
`lsm_syslog_hook!` で C ABI のコールバックを生成する。現在対応するフックは
`syslog`。`security/rust-example/policy.rs` はログをクリアする操作と
読み取りながらクリアする操作だけを `EPERM` で拒否する。他の操作では
既存の権限チェックや他の LSM の判定がそのまま適用される。

## カーネルへの組み込み

このリポジトリのルートで、`KERNEL` に展開済みの Linux 7.3.6 のパスを指定する。
パッチは既存の Kconfig、Kbuild、LSM 数の集計、Rust モジュール宣言を更新する。

```sh
KERNEL=/path/to/linux-7.3.6
patch -d "$KERNEL" -p1 < linux-7.3.6.patch
cp -r rust/kernel/lsm.rs "$KERNEL/rust/kernel/"
cp -r security/rust-example "$KERNEL/security/"
cd "$KERNEL"
make LLVM=1 rustavailable
```

既存の `.config`（新規なら `make LLVM=1 defconfig`）を基に設定し、
現在の LSM リストを保ったまま例を末尾に追加する。

```sh
scripts/config -e SECURITY -e SECURITYFS -e PRINTK -e RUST -e SECURITY_RUST_EXAMPLE
make LLVM=1 olddefconfig
lsms=$(scripts/config -s LSM)
scripts/config --set-str LSM "${lsms:+$lsms,}rust-example"
make LLVM=1 olddefconfig
grep '^CONFIG_SECURITY_RUST_EXAMPLE=y$' .config
make LLVM=1 -j"$(nproc)"
```

`lsm=` 起動引数を使う場合は、そちらのリストにも `rust-example` を追加する。
起動後、securityfs をマウントした状態で `/sys/kernel/security/lsm` に
`rust-example` が含まれることを確認できる。検証用 VM では、通常ログを読める
管理者で `dmesg --syslog` が成功し、`dmesg --syslog --clear` が
`Operation not permitted` になることを確認する。

別のポリシーを追加する場合は、例の `hooks.c` と同様に、固有の名前・ID と
コールバックを `LSM_HOOK_INIT`、`security_add_hooks`、`DEFINE_LSM` で登録する。
例の ID はこのオーバーレイ専用。新しい LSM も `include/linux/lsm_count.h` の
集計に含めること。
