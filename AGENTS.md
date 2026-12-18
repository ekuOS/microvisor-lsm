# Contribution workflow

Split changes into small, reviewable units and use `git commit -S` to sign
each commit as you complete it.

Add or update CI to cover your changes. Run the checks you can locally before
pushing your working branch. Monitor the pushed commit's CI run until it
finishes. If it fails, inspect the logs, fix the issue, push again, and verify
the new run.

Keep shell commands inline in `.github/workflows/pages.yml`; do not add
standalone shell scripts to the repository.

Use Clang and LLVM for kernel builds (`make LLVM=1`) and compile and link
the VM tests with `clang++ -fuse-ld=lld`.

Write C++ tests in C++23. Use four-space indentation, trailing return types
and `noexcept` for non-throwing helpers. Keep test helpers in an anonymous
namespace and use `test::check` from `linux/tests/check.hpp` with descriptive
failure messages.

# Developer notes

Microvisor implements the core data protection of
[Microvisor for SELinux](https://github.com/nexryai/microvisor) in C and runs
without SELinux or a background service. Microvisor's kernel code is C; the
userspace rules generator is Rust, and other kernel code may use Rust.

## Repository layout

- `linux/security/microvisor/` — the Microvisor LSM. The C policy lives in
  `policy.c`; `hooks.c` connects it to the kernel and handles credential and
  inode security storage.
- `linux/tests/` — the C++ VM test executable and its `check.hpp` helpers.
- `userspace/` — the optional `microvisor-rules` generator.
- `packaging/` — the RPM spec, Gentoo ebuild, and container file used inline by
  the Pages workflow.
- `linux-7.3.9.patch` — overlay for the Linux source tree.
- `.github/workflows/kernel.yml` — CI build and VM test run.

## Build into the kernel

The overlay targets
[Linux stable v7.3.9](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/?h=v7.3.9).
From the repository root, set `KERNEL` to the extracted source tree:

```sh
KERNEL=/path/to/linux-7.3.9
patch -d "$KERNEL" -p1 < linux-7.3.9.patch
cp -r linux/security/microvisor "$KERNEL/security/"
cd "$KERNEL"
```

Start with an existing `.config`, or run `make LLVM=1 defconfig` to create
one. Enable Microvisor and append it to the existing LSM list.

```sh
scripts/config -e SECURITY -e SECURITYFS -e SECURITY_MICROVISOR
make LLVM=1 olddefconfig
lsms=$(scripts/config -s LSM)
scripts/config --set-str LSM "${lsms:+$lsms,}microvisor"
make LLVM=1 olddefconfig
grep '^CONFIG_SECURITY_MICROVISOR=y$' .config
make LLVM=1 -j"$(nproc)"
```

If you use the `lsm=` boot parameter, add `microvisor` to that list too.
With securityfs mounted, `/sys/kernel/security/lsm` should list `microvisor`.

## Profile model and invariants

Microvisor pairs a browser executable with its data through the
`security.microvisor` extended attribute. For example, running a trusted
native executable marked `exec:1` assigns profile 1 to the process. Files
marked `data:1` are accessible only to that profile, subject to normal Unix
permissions. Profile IDs are decimal integers from `1` to `2147483647`,
without leading zeros or a trailing newline. Unix group membership and
setgid bits do not select the profile.

- **Process identity:** The profile survives `fork`, Unix credential changes,
  and `exec` of an unmarked program. Every process started by a profiled
  executable inherits the profile, including descendants that pass through
  intermediate unmarked execs. Only mark trusted, root-owned native binaries:
  anything they execute can access the same data. Entering a different marked
  profile requires a trusted executable mount and a safe `exec` from the
  initial user namespace, and enables secure exec. For example, an unprofiled
  process with `no_new_privs` cannot enter.
- **Persistent data labels:** New files and subdirectories inherit the
  parent's data label. A hard link shares the file's label, and moving or
  linking a file into a protected directory requires a matching label.
  Malformed or unreadable labels deny access. Use ext4, XFS, or Btrfs
  directly, without stacked mounts over the data. While active, Microvisor
  permits `security.microvisor` changes only for processes with
  `CAP_SYS_ADMIN` in the initial user namespace.
- **Process and descriptor access:** `CONFIG_MICROVISOR_PTRACE` is enabled by
  default and restricts cross-profile tracing. `CONFIG_MICROVISOR_FD` is
  opt-in (`block_fd_use` is false by default); when enabled, it restricts the
  receipt or use of descriptors for labeled files. Unlabeled descriptors, such
  as Wayland shared memory and sockets, remain shareable. These are
  system-wide switches; a helper that enters another profile cannot use
  inherited descriptors for protected data when FD blocking is enabled.

### Scope

Microvisor protects labeled files from direct access. Code running inside the
browser profile, extensions, debugging APIs, IPC, and browser command-line
options that export data remain trusted. Existing memory mappings are not
revoked. Executables sharing a profile ID can access the same labeled data.

## Userspace rules generator

Build the generator from the repository root:

```sh
cargo build --locked --release --manifest-path userspace/Cargo.toml
userspace/target/release/microvisor-rules > microvisor-labels.sh
```

With no arguments the tool prints a shell script. `sudo microvisor-rules apply`
validates the configuration and labels only the configured executable and data
directory roots. `sudo microvisor-rules restore-exec` validates the
configuration and updates only the configured executable labels, skipping
labels that already match and never touching data directories. Both paths use
`getfattr` and `setfattr` from `attr`. Marking a directory protects existing
descendants at every depth; new files and directories receive persistent
labels, and removing a parent label does not clear child labels. Conflicting
data IDs deny access, and files with pre-existing hard links outside the tree
need explicit labels. Apply full rules as root with browsers stopped; root can
change labels while Microvisor is active. Use trusted paths on local filesystems
without nested mounts and do not follow symlinks. Applying stops at the first
failure without rolling back earlier changes. Removing a YAML entry does not
remove existing labels.

Packages install package-manager hooks (dpkg/APT, RPM/DNF, pacman, and Portage)
that run `microvisor-rules restore-exec` when `/etc/microvisor.yml` exists after
each package install or upgrade. Do not add a resident daemon for relabeling;
keep hook failures from failing the package transaction. On Gentoo, the hook is
sourced from `/etc/portage/bashrc`; users with an existing file must add
`source /usr/share/microvisor-rules/bashrc`.

This is the native LSM schema; it does not use the UUIDs or SELinux domain and
role fields from the SELinux tool.

## GitHub Pages

The [Pages workflow](.github/workflows/pages.yml) builds the Astro/Fumapress
MDX site, the static x86-64 Linux tarball under `downloads/`, and signed
repositories under `apt/`, `dnf/`, `pacman/x86_64/`, and
`gentoo/amd64/23.0/{llvm,multilib}/systemd/`. Set the repository's
**Settings → Pages → Source** to **GitHub Actions**. Pushes to `main` publish the
site, as does a manual run on `main` with `publish` enabled. Pull requests
and non-publishing manual runs test signing with a temporary key.

Before publishing, make `BINHOST_GPG_PRIVATE_KEY` (an armored OpenPGP signing
key) and, for a protected key, `BINHOST_GPG_PASSPHRASE` available to this
repository as Actions secrets. They can be shared with the kernel binhost
through organization secrets. Keep the signing identity stable for upgrades.

Run the documentation and userspace checks locally with Node.js 24, pnpm
10.33.0, and the Rust musl target:

```sh
export DOCS_SITE_URL=https://ekuos.github.io DOCS_BASE_PATH=/microvisor-lsm
pnpm --dir docs install --frozen-lockfile
pnpm --dir docs types:check
pnpm --dir docs build
rustup target add x86_64-unknown-linux-musl
cargo test --locked --release --manifest-path userspace/Cargo.toml --target x86_64-unknown-linux-musl
pnpm --dir docs verify
```

The APT, DNF, pacman, and Gentoo binhost commands live in the workflow's
**Build APT, DNF and pacman packages**, **Build Gentoo GPKGs**, and
**Sign and verify package repositories** steps. Run those steps locally with
the packaging tools they install. The signing step needs
`BINHOST_GPG_PRIVATE_KEY` and, for a protected key, `BINHOST_GPG_PASSPHRASE`
in the environment; without them it uses a disposable test key outside
publishing runs. Each Gentoo signing invocation uses a fresh container,
rebuilds the Portage index, and verifies installation from the signed binhost
with Portage.

## Migrate or maintain a profile

Stop the browser before adding, changing, or removing labels. Root with
`CAP_SYS_ADMIN` in the initial user namespace can change labels while Microvisor
is active; other users cannot. For bulk relabeling, booting without `microvisor`
in the active LSM list remains available.

When migrating an existing profile, label **every existing inode**,
including symlinks themselves, as well as the browser executable.
**Old GID-only deployments must be relabeled before booting this version.**
Verify labels with `getfattr -n security.microvisor PATH`. Preserve labels
when restoring a backup, and verify that package updates have not replaced
the labeled executable with an unlabeled one.

## Implementation and CI

The C policy is in `linux/security/microvisor/policy.c`; `hooks.c` connects it
to the kernel and handles credential and inode security storage. Denials are
logged with `pr_warn_ratelimited()` so `dmesg` shows the process, profile IDs,
and inode without flooding the log. Like SELinux, Microvisor loads labels at
inode instantiation and supplies persistent labels to the filesystem at inode
creation. CI builds the kernel with SELinux disabled and boots an ext4 VM to
test profile transitions, label inheritance, access restrictions, and denial
logging.
