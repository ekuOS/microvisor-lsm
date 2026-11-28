# shellcheck shell=bash

init_signing_key() {
    local passphrase=${BINHOST_GPG_PASSPHRASE:-}
    local -a fingerprints
    if [[ -z ${BINHOST_GPG_PRIVATE_KEY:-} || $passphrase == *$'\n'* || $passphrase == *$'\r'* ]]; then
        printf 'Set BINHOST_GPG_PRIVATE_KEY and, if needed, a single-line BINHOST_GPG_PASSPHRASE\n' >&2
        return 1
    fi

    export GNUPGHOME="$1"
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
    local listing
    listing=$(gpg --with-colons --list-secret-keys |
        awk -F: '$1 == "sec" { primary = 1 } $1 == "fpr" && primary { print $10; primary = 0 }')
    mapfile -t fingerprints <<< "$listing"
    if [[ ${#fingerprints[@]} != 1 || -z ${fingerprints[0]} ]]; then
        printf 'Expected exactly one secret signing key\n' >&2
        return 1
    fi
    signing_fingerprint=${fingerprints[0]}
}
