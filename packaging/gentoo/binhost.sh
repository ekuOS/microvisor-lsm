#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || ( $1 != build && $1 != sign ) || ( $2 != llvm && $2 != multilib ) ]]; then
    printf 'Usage: %s {build|sign} {llvm|multilib}\n' "$0" >&2
    exit 2
fi

packaging=$(cd -- "$(dirname -- "$0")/.." && pwd)
host="/site/gentoo/amd64/23.0/$2/systemd"
overlay=/var/db/repos/ekuos-microvisor
work=$(mktemp -d)
trap 'gpgconf --homedir "$work/gnupg" --kill all 2>/dev/null || true; rm -rf -- "$work"' EXIT
chmod 755 "$work"
profile=default/linux/amd64/23.0
if [[ $2 == llvm ]]; then
    profile+=/llvm
fi
profile+=/systemd
[[ $(readlink -f /etc/portage/make.profile) == "/var/db/repos/gentoo/profiles/$profile" ]]

archive=/site/downloads/microvisor-rules-linux-x86_64.tar.gz
version=$(tar -xOzf "$archive" VERSION)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
category=app-admin
name=microvisor-rules
cpv="$category/$name-$version"
atom="=$cpv"
ebuild="$overlay/$category/$name/$name-$version.ebuild"
distfile="$name-$version-linux-x86_64.tar.gz"

setup_overlay() {
    mkdir -p /etc/portage/repos.conf
    cat > /etc/portage/repos.conf/ekuos-microvisor.conf <<EOF
[ekuos-microvisor]
location = $overlay
auto-sync = no
EOF
    printf '%s ~amd64\n' "$atom" >> /etc/portage/package.accept_keywords/ekuos-microvisor
}

build() {
    setup_overlay
    mkdir -p "$overlay/"{metadata,profiles,"$category/$name"} /site/gentoo/distfiles
    printf '%s\n' ekuos-microvisor > "$overlay/profiles/repo_name"
    printf '%s\n' "$category" > "$overlay/profiles/categories"
    printf '%s\n' 'masters = gentoo' 'thin-manifests = true' 'sign-manifests = false' > "$overlay/metadata/layout.conf"
    install -m644 "$packaging/gentoo/microvisor-rules.ebuild" "$ebuild"
    install -m644 "$archive" "/site/gentoo/distfiles/$distfile"

    export DISTDIR=/site/gentoo/distfiles PKGDIR="$host" BINPKG_FORMAT=gpkg
    export FEATURES='-getbinpkg -binpkg-signing -binpkg-request-signature -ipc-sandbox -network-sandbox -pid-sandbox'
    ebuild "$ebuild" manifest
    emerge --jobs=1 --nodeps --buildpkgonly "$atom"
    tar --owner=0 --group=0 -czf "$host/overlay.tar.gz" -C "$overlay" .
    chmod -R a+rX "$host"
}

sign() {
    local signing_fingerprint
    source "$packaging/signing.sh"
    init_signing_key "$work/gnupg"
    mkdir -p /run/lock
    mkdir -m700 "$work/verify"
    gpg --homedir "$work/verify" --batch --import /site/signing-key.asc
    printf '%s:6:\n' "$signing_fingerprint" |
        gpg --homedir "$work/verify" --batch --import-ownertrust
    gpg --homedir "$work/verify" --batch --check-trustdb
    chmod -R a+rX "$work/verify"
    chmod 755 "$work/verify"

    export PKGDIR="$host" BINPKG_FORMAT=gpkg
    export FEATURES='binpkg-request-signature compress-index -ipc-sandbox -network-sandbox -pid-sandbox'
    export BINPKG_GPG_SIGNING_GPG_HOME="$GNUPGHOME" BINPKG_GPG_SIGNING_KEY="$signing_fingerprint"
    export BINPKG_GPG_VERIFY_GPG_HOME="$work/verify"
    shopt -s nullglob
    local packages=("$host/$category/$name/"*.gpkg.tar)
    [[ ${#packages[@]} == 1 ]]
    gpkg-sign --allow-unsigned "${packages[0]}"
    rm -f -- "$host/Packages" "$host/Packages.gz"
    emaint binhost --fix
    emaint binhost --check
    grep -Fx "CPV: $cpv" "$host/Packages"
    grep -Fx "REPO: ekuos-microvisor" "$host/Packages"
    (
        cd "$host"
        sha256sum Packages Packages.gz overlay.tar.gz "${packages[0]#"$host/"}" > SHA256SUMS
        gpg --local-user "$signing_fingerprint" --armor --detach-sign SHA256SUMS
        gpgv --keyring /site/signing-key.gpg SHA256SUMS.asc SHA256SUMS
        sha256sum --check SHA256SUMS
    )

    setup_overlay
    mkdir -p "$overlay"
    tar -xzf "$host/overlay.tar.gz" -C "$overlay"
    rm -f -- /etc/portage/binrepos.conf/gentoo.conf
    cat > /etc/portage/binrepos.conf/ekuos-microvisor.conf <<EOF
[ekuos-microvisor]
sync-uri = file://$host/
verify-signature = true
EOF
    PKGDIR="$work/client-packages" \
        emerge --getbinpkgonly --nodeps --oneshot "$atom"
    tar -xOzf "$archive" microvisor-rules | cmp - /usr/bin/microvisor-rules
    chmod -R a+rX "$host"
}

"$1"
