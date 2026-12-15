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

- Marking a directory protects existing descendants immediately. New files
  and directories also receive persistent labels when created.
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

Stop all Google Chrome instances. The example protects Chrome's default
profile and cache. Replace `nexryai` with your desktop account. If the profile
directories do not exist yet, start Chrome once, close it, and then continue.

```yaml
schema_version: 1
profiles:
  - id: 1
    executable: /opt/google/chrome/chrome
    data_directories:
      - /home/nexryai/.config/google-chrome
      - /home/nexryai/.cache/google-chrome
```

Save this as `/etc/microvisor.yml`, then apply the labels as root with Chrome
stopped:

```sh
sudo microvisor-rules apply
```

To preview the commands, run `microvisor-rules` without arguments.

Launch Chrome normally:

```sh
/opt/google/chrome/chrome
```

Reading the profile from an ordinary terminal should fail:

```sh
ls /home/nexryai/.config/google-chrome
# Permission denied
```

Check a label with `getfattr -n security.microvisor PATH`. Denied access is
recorded in the kernel log; inspect it with `dmesg`.

To protect a second browser with a different executable, use a new ID and mark
both its executable and data directory with that ID. Cache or other directories
that also need protection can use the same data ID as the profile.

## Change or remove protection

Stop the browser before changing or removing labels. Root can change labels
while Microvisor is active; other users cannot. For bulk relabeling, you can
also boot without Microvisor in the active LSM list. Update the kernel before
using the directory-only rules tool. It labels the executable and each configured
directory. Removing a directory label does not clear persistent child labels.
Conflicting data IDs deny access. Inherited protection is path-specific:
label files with pre-existing hard links outside the tree explicitly.

After restoring a backup, check that the labels are present. Package updates can
replace the browser with an unlabeled copy, so verify it with `getfattr` after
updates.
