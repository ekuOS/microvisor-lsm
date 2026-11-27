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

Choose a profile ID from `1` through `2147483647`. The `security.microvisor`
extended attribute takes a plain ASCII value: `exec:1` marks a native browser
executable and `data:1` marks its data. Use decimal IDs without leading zeros
or a trailing newline. Unix ownership, group membership, and setgid bits do
not select the profile. Normal Unix access checks still apply.

For example, provision a **fresh** Chromium profile on ext4, XFS, or Btrfs
while Microvisor is inactive. Substitute the actual package binary (not a
shell launcher) and the desktop account:

```sh
sudo install -d -m 0755 /var/lib/microvisor
sudo install -d -o alice -m 0700 /var/lib/microvisor/chromium
sudo setfattr -n security.microvisor -v data:1 /var/lib/microvisor/chromium
sudo setfattr -n security.microvisor -v exec:1 /usr/lib64/chromium-browser/chromium-browser
```

After booting with Microvisor active, stop any existing Chromium instance.
As `alice`, launch the marked browser with
`--user-data-dir=/var/lib/microvisor/chromium`. The browser should be able to
save and reopen its profile; `ls /var/lib/microvisor/chromium` from an
ordinary terminal as `alice` should fail with `Permission denied`.
Mark separate cache directories with the same data label if they also need
protection. Different browsers can use different IDs. Profiles sharing
one executable label can access each other's data, subject to normal DAC.

- The browser keeps its profile across fork and Unix credential changes.
  On exec, an unmarked program loses the profile. Only mark trusted,
  root-owned native binaries and helpers that actually need the data.
  Entering a new profile requires a trusted executable mount and a safe
  exec from the initial user namespace; for example, an unprofiled process
  with `no_new_privs` cannot enter. Entering enables secure exec.
- Label **every existing inode**, not just the directory, during migration.
  New files and subdirectories inherit `data:<id>` as a persistent xattr
  during creation. A file moved or linked into a protected directory must
  already have the matching label. As in SELinux's `d_instantiate` and
  `inode_init_security` hooks, Microvisor loads labels into inode security
  blobs and supplies xattrs to the filesystem at creation time. Malformed
  or unreadable labels deny access. Labeling is supported on the three local
  filesystems above; use them directly, without stacked mounts over the data.
- Existing GID-only deployments **must be relabeled before booting this
  version**: old GIDs have no policy meaning. With the browser stopped and
  Microvisor inactive, label the actual executable and each existing profile
  inode (including symlinks themselves). Confirm labels with
  `getfattr -n security.microvisor PATH`. Preserve them across backups and
  package upgrades. Active Microvisor rejects manual label changes, even by
  root; boot without it to provision, change, or remove labels.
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
