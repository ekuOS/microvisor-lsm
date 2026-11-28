#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    printf 'Usage: %s OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi

repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
manifest="$repo/userspace/Cargo.toml"
target_dir="$repo/userspace/target"
target=x86_64-unknown-linux-musl
archive=microvisor-rules-linux-x86_64.tar.gz
output=$1

cargo build --locked --release --manifest-path "$manifest" \
    --target-dir "$target_dir" --target "$target"
package_id=$(cargo pkgid --locked --manifest-path "$manifest")

staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
install -m 0755 "$target_dir/$target/release/microvisor-rules" "$staging/microvisor-rules"
printf '%s\n' "${package_id##*[#@]}" > "$staging/VERSION"

mkdir -p -- "$output"
tar --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$staging" \
    -cf - microvisor-rules VERSION | gzip -n > "$output/$archive"
(
    cd -- "$output"
    sha256sum "$archive" > SHA256SUMS
    sha256sum -c SHA256SUMS
)

mkdir "$staging/unpacked"
tar -xzf "$output/$archive" -C "$staging/unpacked"
binary="$staging/unpacked/microvisor-rules"
headers=$(LC_ALL=C readelf -l -d "$binary")
if grep -Eq '\bINTERP\b|\(NEEDED\)' <<< "$headers"; then
    printf 'Published executable must be statically linked\n' >&2
    exit 1
fi

status=0
usage=$("$binary" --help 2>&1) || status=$?
if [[ $status != 1 || $usage != 'usage: microvisor-rules [apply] (reads /etc/microvisor.yml)' ]]; then
    printf 'Unexpected output from packaged executable (status %s): %s\n' "$status" "$usage" >&2
    exit 1
fi
