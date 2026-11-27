# Microvisor

Microvisor is a Linux Security Module (LSM) that protects browser profile files
such as cookies, history, and local storage from direct access by other
processes, even when they run as the same desktop user. It implements the core
data protection of [Microvisor for SELinux](https://github.com/nexryai/microvisor)
in Rust and runs without SELinux or a background service. The optional
`microvisor-rules` tool generates filesystem label rules from a YAML file.

## How protection works

Microvisor pairs a browser executable with its data through the
`security.microvisor` extended attribute. For example, running a trusted
native executable marked `exec:1` assigns profile 1 to the process. Files
marked `data:1` are accessible only to that profile, subject to normal Unix
permissions. Profile IDs are decimal integers from `1` to `2147483647`,
without leading zeros or a trailing newline. Unix group membership and
setgid bits do not select the profile.

- **Process identity:** The profile survives `fork` and Unix credential
  changes. Executing an unmarked program clears it. Only mark trusted,
  root-owned native binaries and helpers that need access. Entering a new
  profile requires a trusted executable mount and a safe `exec` from the
  initial user namespace, and enables secure exec. For example, an
  unprofiled process with `no_new_privs` cannot enter.
- **Persistent data labels:** New files and subdirectories inherit the
  parent's data label. A hard link shares the file's label, and moving or
  linking a file into a protected directory requires a matching label.
  Malformed or unreadable labels deny access. Use ext4, XFS, or Btrfs
  directly, without stacked mounts over the data.
- **Process and descriptor access:** `CONFIG_MICROVISOR_PTRACE` and
  `CONFIG_MICROVISOR_FD` are enabled by default. They restrict cross-profile
  tracing and the receipt or use of descriptors opened by the browser.
  These are system-wide switches; an unmarked helper may be unable to use
  inherited browser descriptors.

### Scope

Microvisor protects labeled files from direct access. Code running inside the
browser profile, extensions, debugging APIs, IPC, and browser command-line
options that export data remain trusted. Existing memory mappings are not
revoked. Executables sharing a profile ID can access the same labeled data.

## Build into the kernel

The overlay targets
[Linux stable v7.3.6](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v7.3.6).
From the repository root, set `KERNEL` to the extracted source tree:

```sh
KERNEL=/path/to/linux-7.3.6
patch -d "$KERNEL" -p1 < linux-7.3.6.patch
cp linux/rust/kernel/lsm.rs "$KERNEL/rust/kernel/"
cp -r linux/security/microvisor linux/security/rust-example "$KERNEL/security/"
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

## Set up a Chromium profile

For example, provision a **fresh** Chromium profile on ext4, XFS, or Btrfs
while Microvisor is inactive. Substitute the actual package binary (not a
shell launcher) and the desktop account:

```sh
sudo install -d -m 0755 /var/lib/microvisor
sudo install -d -o alice -m 0700 /var/lib/microvisor/chromium
sudo setfattr -n security.microvisor -v data:1 /var/lib/microvisor/chromium
sudo setfattr -n security.microvisor -v exec:1 /usr/lib64/chromium-browser/chromium-browser
```

With Microvisor active and no other Chromium instance running, launch the
marked browser as `alice` with
`--user-data-dir=/var/lib/microvisor/chromium`. The browser should be able to
save and reopen its profile; `ls /var/lib/microvisor/chromium` from an
ordinary terminal as `alice` should fail with `Permission denied`.
Mark separate cache directories with the same data label if they also need
protection. Use a different ID for each browser that should have separate access.

## Generate rules from `/etc/microvisor.yml`

Create the data directories before applying rules. List the actual native
browser binary and its data directories in `/etc/microvisor.yml`:

```yaml
schema_version: 1
profiles:
  - id: 1
    executable: /usr/lib64/chromium-browser/chromium-browser
    data_directories:
      - /var/lib/microvisor/chromium
```

IDs are numeric and unique. This is the native LSM schema; it does not use
the UUIDs or SELinux domain and role fields from the SELinux tool.

```sh
cargo build --locked --release --manifest-path userspace/Cargo.toml
userspace/target/release/microvisor-rules > microvisor-labels.sh
```

The program only emits a shell script. Review it before running
`sudo sh microvisor-labels.sh` while Microvisor is inactive and browsers are
stopped. Use trusted paths on local filesystems without nested mounts; the
recursive commands label symlinks themselves and do not follow them.
The generated script requires `find` and `setfattr` (usually provided by the
`attr` package). It stops at the first failing command without rolling back
earlier changes. Removing a YAML entry does not remove existing labels.

## Migrate or maintain a profile

Stop the browser and boot without `microvisor` in the active LSM list before
adding, changing, or removing labels. While active, Microvisor rejects manual
label changes, including changes by root.

When migrating an existing profile, label **every existing inode**,
including symlinks themselves, as well as the browser executable.
**Old GID-only deployments must be relabeled before booting this version.**
Verify labels with `getfattr -n security.microvisor PATH`. Preserve labels
when restoring a backup, and verify that package updates have not replaced
the labeled executable with an unlabeled one.

## Implementation

The Rust policy is in `linux/security/microvisor/policy.rs`; `hooks.c` connects it
to the kernel and handles credential and inode security storage. Like SELinux,
Microvisor loads labels at inode instantiation and supplies persistent labels
to the filesystem at inode creation. CI builds the kernel with SELinux disabled
and boots an ext4 VM to test profile transitions, label inheritance, and access
restrictions. The independent `linux/security/rust-example/` LSM demonstrates the
Rust `syslog` hook.
