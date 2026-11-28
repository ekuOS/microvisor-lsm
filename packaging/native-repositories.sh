#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || ( $1 != build && $1 != sign ) ]]; then
    printf 'Usage: %s {build|sign} SITE_DIRECTORY\n' "$0" >&2
    exit 2
fi

packaging=$(cd -- "$(dirname -- "$0")" && pwd)
site=$(cd -- "$2" && pwd)
work=$(mktemp -d)
cleanup() {
    if [[ -d "$work/gnupg" ]]; then
        gpgconf --homedir "$work/gnupg" --kill all || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

build() {
    local version binary repo deb rpm arch payload
    mkdir "$work/payload"
    tar -xzf "$site/downloads/microvisor-rules-linux-x86_64.tar.gz" -C "$work/payload"
    version=$(<"$work/payload/VERSION")
    if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        printf 'Expected a release version (major.minor.patch), got: %s\n' "$version" >&2
        return 1
    fi
    binary="$work/payload/microvisor-rules"

    for repo in apt dnf pacman; do
        if [[ -e "$site/$repo" ]]; then
            printf 'Repository already exists: %s/%s\n' "$site" "$repo" >&2
            return 1
        fi
    done
    mkdir -p "$work/repos/apt" "$work/repos/dnf" "$work/repos/pacman/x86_64"

    deb="$work/repos/apt/microvisor-rules_${version}-1_amd64.deb"
    install -Dm755 "$binary" "$work/deb/usr/bin/microvisor-rules"
    mkdir "$work/deb/DEBIAN"
    cat > "$work/deb/DEBIAN/control" <<EOF
Package: microvisor-rules
Version: $version-1
Architecture: amd64
Maintainer: ekuOS <kernel@ekuos.github.io>
Section: utils
Priority: optional
Depends: attr, findutils
Description: Configure browser profile labels for Microvisor
 Apply Microvisor labels from /etc/microvisor.yml or print the commands to apply them.
EOF
    dpkg-deb --root-owner-group --build "$work/deb" "$deb"

    rpmbuild --define "_topdir $work/rpmbuild" \
        --define "_sourcedir $work/payload" \
        --define "_rpmdir $work/repos/dnf" \
        --define "package_version $version" -bb "$packaging/microvisor-rules.spec"
    rpm="$work/repos/dnf/x86_64/microvisor-rules-$version-1.x86_64.rpm"

    arch="$work/repos/pacman/x86_64/microvisor-rules-$version-1-x86_64.pkg.tar.zst"
    install -Dm755 "$binary" "$work/arch/usr/bin/microvisor-rules"
    cat > "$work/arch/.PKGINFO" <<EOF
pkgname = microvisor-rules
pkgbase = microvisor-rules
pkgver = $version-1
pkgdesc = Configure browser profile labels for Microvisor
url = https://github.com/ekuOS/microvisor-lsm
builddate = $(date +%s)
packager = ekuOS
size = $(stat -c %s "$binary")
arch = x86_64
license = Unspecified
depend = attr
depend = findutils
EOF
    bsdtar --format=mtree --options='!all,type,uid,gid,mode,time,size,sha256,link' \
        --uid 0 --gid 0 -czf "$work/arch/.MTREE" -C "$work/arch" .PKGINFO usr
    tar --zstd --owner=0 --group=0 -cf "$arch" -C "$work/arch" .PKGINFO .MTREE usr
    mkdir "$work/pacman-db"
    pacman --config /dev/null --dbpath "$work/pacman-db" -Qip "$arch"

    # Verify every native package carries the same executable as the tarball.
    payload=usr/bin/microvisor-rules
    dpkg-deb -x "$deb" "$work/check-deb"
    cmp "$binary" "$work/check-deb/$payload"
    rpm2cpio "$rpm" | bsdtar -xOf - "./$payload" | cmp "$binary" -
    bsdtar -xOf "$arch" "$payload" | cmp "$binary" -
    mv "$work/repos/"{apt,dnf,pacman} "$site/"
}

sign() {
    local fingerprint passphrase signature index
    local -a fingerprints rpm arch
    passphrase=${BINHOST_GPG_PASSPHRASE:-}
    if [[ -z ${BINHOST_GPG_PRIVATE_KEY:-} || $passphrase == *$'\n'* || $passphrase == *$'\r'* ]]; then
        printf 'Set BINHOST_GPG_PRIVATE_KEY and, if needed, a single-line BINHOST_GPG_PASSPHRASE\n' >&2
        return 1
    fi

    export GNUPGHOME="$work/gnupg"
    install -d -m 0700 "$GNUPGHOME"
    (
        umask 077
        printf '%s\n' 'batch' 'pinentry-mode loopback' > "$GNUPGHOME/gpg.conf"
        if [[ -n $passphrase ]]; then
            printf '%s\n' "$passphrase" > "$GNUPGHOME/passphrase"
            printf 'passphrase-file %s\n' "$GNUPGHOME/passphrase" >> "$GNUPGHOME/gpg.conf"
        fi
    )
    export -n BINHOST_GPG_PRIVATE_KEY BINHOST_GPG_PASSPHRASE
    printf '%s\n' "$BINHOST_GPG_PRIVATE_KEY" | gpg --import
    unset BINHOST_GPG_PRIVATE_KEY BINHOST_GPG_PASSPHRASE
    fingerprints=$(gpg --with-colons --list-secret-keys |
        awk -F: '$1 == "sec" { primary = 1 } $1 == "fpr" && primary { print $10; primary = 0 }')
    mapfile -t fingerprints <<< "$fingerprints"
    if [[ ${#fingerprints[@]} != 1 || -z ${fingerprints[0]} ]]; then
        printf 'Expected exactly one secret signing key\n' >&2
        return 1
    fi
    fingerprint=${fingerprints[0]}
    gpg --output "$site/signing-key.gpg" --export "$fingerprint"
    gpg --armor --output "$site/signing-key.asc" --export "$fingerprint"

    (
        cd "$site/apt"
        apt-ftparchive packages . > Packages
        apt-ftparchive -o APT::FTPArchive::Release::Origin=ekuOS \
            -o APT::FTPArchive::Release::Architectures=amd64 release . > "$work/Release"
        mv "$work/Release" Release
        gpg --local-user "$fingerprint" --output InRelease --clearsign Release
        gpg --local-user "$fingerprint" --armor --output Release.gpg --detach-sign Release
        gpgv --keyring "$site/signing-key.gpg" InRelease
        gpgv --keyring "$site/signing-key.gpg" Release.gpg Release
    )

    shopt -s nullglob
    rpm=("$site/dnf/x86_64/"*.rpm)
    arch=("$site/pacman/x86_64/"*.pkg.tar.zst)
    if [[ ${#rpm[@]} != 1 || ${#arch[@]} != 1 ]]; then
        printf 'Expected one RPM and one pacman package\n' >&2
        return 1
    fi
    mkdir "$work/rpmdb"
    rpm --dbpath "$work/rpmdb" --import "$site/signing-key.asc"
    rpmsign --define "_gpg_name $fingerprint" --define "_gpg_path $GNUPGHOME" \
        --define '__gpg /usr/bin/gpg' --define '_gpg_digest_algo sha256' --addsign "${rpm[0]}"
    signature=$(rpmkeys --dbpath "$work/rpmdb" --checksig "${rpm[0]}")
    if [[ $signature != *'signatures OK' ]]; then
        printf 'RPM signature missing: %s\n' "$signature" >&2
        return 1
    fi
    createrepo_c "$site/dnf"
    index="$site/dnf/repodata/repomd.xml"
    gpg --local-user "$fingerprint" --armor --detach-sign "$index"
    gpgv --keyring "$site/signing-key.gpg" "$index.asc" "$index"

    (
        cd "$site/pacman/x86_64"
        gpg --local-user "$fingerprint" --detach-sign "${arch[0]}"
        gpgv --keyring "$site/signing-key.gpg" "${arch[0]}.sig" "${arch[0]}"
        repo-add ekuos-microvisor.db.tar.gz "${arch[0]##*/}"
        for index in ekuos-microvisor.db ekuos-microvisor.files; do
            # Pages artifacts cannot contain symlinks.
            rm -- "$index"
            mv -- "$index.tar.gz" "$index"
            gpg --local-user "$fingerprint" --detach-sign "$index"
            gpgv --keyring "$site/signing-key.gpg" "$index.sig" "$index"
        done
    )
}

"$1"
