#!/usr/bin/env bash
set -euo pipefail

repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
bash "$repo/packaging/native-repositories.sh" sign "$repo/docs/dist"
for flavor in multilib llvm; do
    docker run --rm --network=none \
        -e BINHOST_GPG_PRIVATE_KEY -e BINHOST_GPG_PASSPHRASE \
        -v "$repo/packaging:/packaging:ro" -v "$repo/docs/dist:/site" \
        "microvisor-gentoo:$flavor" bash /packaging/gentoo/binhost.sh sign "$flavor"
done
