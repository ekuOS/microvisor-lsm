# Rust LSM overlay

This overlay provides an example built-in Linux Security Module (LSM) for
[Linux stable v7.3.6](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v7.3.6).
The framework currently supports the `syslog` hook. Implement `SyslogPolicy`
from `rust/kernel/lsm.rs` and use `lsm_syslog_hook!` to generate a C ABI
callback. The example in `security/rust-example/policy.rs` rejects the clear and
read-and-clear operations with `EPERM`. Existing permission checks and other
LSMs still apply to all other operations.

## Build into the kernel

From the root of this repository, set `KERNEL` to the path of the extracted
Linux 7.3.6 source tree. The patch updates the existing Kconfig and Kbuild
files, the LSM count, and the Rust module declarations.

```sh
KERNEL=/path/to/linux-7.3.6
patch -d "$KERNEL" -p1 < linux-7.3.6.patch
cp -r rust/kernel/lsm.rs "$KERNEL/rust/kernel/"
cp -r security/rust-example "$KERNEL/security/"
cd "$KERNEL"
make LLVM=1 rustavailable
```

Start with an existing `.config`, or run `make LLVM=1 defconfig` to create
one. Enable the example and append it to the existing LSM list.

```sh
scripts/config -e SECURITY -e SECURITYFS -e PRINTK -e RUST -e SECURITY_RUST_EXAMPLE
make LLVM=1 olddefconfig
lsms=$(scripts/config -s LSM)
scripts/config --set-str LSM "${lsms:+$lsms,}rust-example"
make LLVM=1 olddefconfig
grep '^CONFIG_SECURITY_RUST_EXAMPLE=y$' .config
make LLVM=1 -j"$(nproc)"
```

If you use the `lsm=` kernel command-line parameter, add `rust-example` to
that list too. After booting with securityfs mounted, check that
`/sys/kernel/security/lsm` lists `rust-example`. In a test VM, use an
administrator account that can normally read the kernel log. Verify that
`dmesg --syslog` succeeds and `dmesg --syslog --clear` fails with
`Operation not permitted`.

To add another LSM, follow the example in `hooks.c`: give it a unique name
and ID, and register its callback using `LSM_HOOK_INIT`,
`security_add_hooks`, and `DEFINE_LSM`. The example's ID is private to this
overlay. Include each new LSM in the count in `include/linux/lsm_count.h`.
