# Rust LSM overlay

Microvisor is a built-in Rust LSM for protecting browser profiles on
[Linux stable v7.3.6](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v7.3.6).
Like [Microvisor for SELinux](https://github.com/nexryai/microvisor), it
restricts direct access to application data, including access by other
processes running as the same desktop user. It does not require SELinux.
`security/microvisor/policy.rs` makes the policy decisions; `hooks.c` connects
them to the kernel. A separate `security/rust-example` LSM demonstrates the
`syslog` hook and can be enabled independently.

## Build into the kernel

From the root of this repository, set `KERNEL` to the path of the extracted
Linux 7.3.6 source tree. The patch updates the existing Kconfig and Kbuild
files, the LSM count, and the Rust module declarations.

```sh
KERNEL=/path/to/linux-7.3.6
patch -d "$KERNEL" -p1 < linux-7.3.6.patch
cp -r rust/kernel/lsm.rs "$KERNEL/rust/kernel/"
cp -r security/microvisor security/rust-example "$KERNEL/security/"
cd "$KERNEL"
make LLVM=1 rustavailable
```

Start with an existing `.config`, or run `make LLVM=1 defconfig` to create
one. Enable Microvisor and append it to the existing LSM list.

```sh
scripts/config -e SECURITY -e SECURITYFS -e RUST -e SECURITY_MICROVISOR
make LLVM=1 olddefconfig
lsms=$(scripts/config -s LSM)
scripts/config --set-str LSM "${lsms:+$lsms,}microvisor"
make LLVM=1 olddefconfig
grep '^CONFIG_SECURITY_MICROVISOR=y$' .config
make LLVM=1 -j"$(nproc)"
```

If you use the `lsm=` boot parameter, add `microvisor` to that list too.
With securityfs mounted, `/sys/kernel/security/lsm` should list `microvisor`.

## Give a browser its own data directory

Reserve host GIDs **60000–60999** for data and **61000–61999** for native
executables. Check for existing uses, including container subordinate GID
ranges, before enabling the LSM. The two ranges pair by offset: a browser
binary marked `61000` can access data marked `60000`. Unix group membership
does not grant profile access, and the browser does not need a setgid binary.

For example, provision a **fresh** Chromium profile on a local filesystem
while Microvisor is inactive. Substitute the actual package binary (not a
shell launcher) and the desktop account:

```sh
sudo install -d -m 0755 /var/lib/microvisor
sudo install -d -o alice -g 60000 -m 2700 /var/lib/microvisor/chromium
sudo chgrp 61000 /usr/lib64/chromium-browser/chromium-browser
```

After booting with Microvisor active, stop any existing Chromium instance.
As `alice`, launch the marked browser with
`--user-data-dir=/var/lib/microvisor/chromium`. The browser should be able to
save and reopen its profile; `ls /var/lib/microvisor/chromium` from an
ordinary terminal as `alice` should fail with `Permission denied`.
Mark separate cache directories with the same data GID if they also need
protection. Different browsers can use different pairs. Profiles sharing
one executable label can access each other's data, subject to normal DAC.

- The browser keeps its profile across fork and Unix credential changes.
  On exec, an unmarked program loses the profile. Only mark trusted,
  root-owned native binaries and helpers that actually need the data.
  Entering a new profile requires a trusted executable mount and a safe
  exec from the initial user namespace; for example, an unprofiled process
  with `no_new_privs` cannot enter. Entering enables secure exec.
- Set the data GID on **every existing inode** and set the setgid bit on
  **every data directory** during offline migration. New children inherit the
  GID. If a browser or installer clears a directory's setgid bit, writes into
  it fail closed. A file moved or linked into a protected directory must
  already have the matching label. Keep executable labels intact on package
  upgrades and provision profiles before any process opens or maps the data.
- `CONFIG_MICROVISOR_PTRACE` and `CONFIG_MICROVISOR_FD` are on by default.
  They restrict cross-profile tracing and receiving or using files opened by
  the browser (including reads, writes, ioctls and file mappings). These are
  system-wide switches. Inherited browser descriptors may therefore be
  unusable by an unmarked external helper.
- This protects labeled files from direct access. It is not a browser
  sandbox: code running in the browser profile, extensions, debugging APIs,
  IPC, and browser command-line options that export data remain trusted.
  Already established mappings are not revoked. For offline maintenance or
  recovery, stop the browser and boot without `microvisor` in the LSM list.
