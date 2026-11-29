# Microvisor

Microvisor protects your browser profile — cookies, history, saved logins, local
storage, and other site data — from other programs on your Linux computer, even
when they run as your own user. It is a Linux Security Module, so it does not
require SELinux or a background service.

[User guide and `microvisor-rules` download](https://ekuos.github.io/microvisor-lsm/) ·
[APT, DNF, pacman, and Gentoo repositories](https://ekuos.github.io/microvisor-lsm/en/installation)

## What it protects

Microvisor gives a browser and its profile the same numeric ID. Only processes
with that ID can open the marked profile directly. Other programs, including
your terminal and file manager, get `Permission denied`. Normal Unix
permissions still apply.

- New files and folders inside the profile inherit its protection.
- Processes started by the browser inherit its profile, including helpers and
  their descendants.
- Different IDs keep separate browser executables and their data apart.
- A file or folder with an invalid label is inaccessible.

Code running inside the browser — extensions, debugging interfaces, IPC, and
command-line options that export data — remains trusted. Only mark trusted
executables: anything they execute can access the same data. Microvisor
prevents direct file access; it does not revoke memory that a process already
mapped.

## Requirements

- A Linux kernel with Microvisor enabled.
- A local ext4, XFS, or Btrfs filesystem for the profile, without stacked mounts
  over it.
- `setfattr` and `getfattr`, usually provided by the `attr` package.

## Protect a browser profile

Use a fresh profile and stop all browser instances first. Run the label
commands as root; they work while Microvisor is active. Replace `alice` with
your desktop account and use the actual browser binary, not a shell launcher.

```sh
sudo install -d -m 0755 /var/lib/microvisor
sudo install -d -o alice -m 0700 /var/lib/microvisor/chromium
sudo setfattr -n security.microvisor -v data:1 /var/lib/microvisor/chromium
sudo setfattr -n security.microvisor -v exec:1 /usr/lib64/chromium-browser/chromium-browser
```

Launch the browser with the protected directory as its profile:

```sh
/usr/lib64/chromium-browser/chromium-browser \
    --user-data-dir=/var/lib/microvisor/chromium
```

Saving and reopening the profile should work normally. From an ordinary
terminal, reading the profile should fail:

```sh
ls /var/lib/microvisor/chromium
# Permission denied
```

Check a label with `getfattr -n security.microvisor PATH`. Denied access is
recorded in the kernel log; inspect it with `dmesg`.

To protect a second browser with a different executable, use a new ID and mark
both its executable and data directory with that ID. Cache or other directories
that also need protection can use the same data ID as the profile.

## Use a configuration file

If your system provides the `microvisor-rules` helper, create
`/etc/microvisor.yml` and describe each profile:

```yaml
schema_version: 1
profiles:
  - id: 1
    executable: /usr/lib64/chromium-browser/chromium-browser
    data_directories:
      - /var/lib/microvisor/chromium
```

Create the data directories first. Use unique positive IDs. Apply the labels as
root with the browsers stopped:

```sh
sudo microvisor-rules apply
```

To preview the commands, run `microvisor-rules` without arguments.

## Change or remove protection

Stop the browser before changing or removing labels. Root can change labels
while Microvisor is active; other users cannot. For bulk relabeling, you can
also boot without Microvisor in the active LSM list. Label every existing file
and folder in the profile, including symlinks themselves, as well as the
browser executable.

After restoring a backup, check that the labels are present. Package updates can
replace the browser with an unlabeled copy, so verify it with `getfattr` after
updates.
