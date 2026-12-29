#!/usr/bin/env bash
# Installs the files of a release that is not published yet. Only the download
# is replaced: curl takes the files from a folder.
set -euo pipefail

assets="$(cd -- "${1:?folder with the release files}" && pwd)"
export SSJACK_RELEASE_TAG="${2:?version tag}" SSJACK_RELEASE_ASSETS="$assets"
commit="${3:?source commit}"
target="${4:?system and processor, such as linux/arm64}"
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
temporary="$(mktemp -d "${TMPDIR:-/tmp}/ssjack-release-test.XXXXXXXX")"
trap 'rm -rf -- "$temporary"' EXIT
mkdir "$temporary/tools"
cat > "$temporary/tools/curl" <<'MOCK'
#!/bin/sh
set -eu
out='' url=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output) out=$2; shift 2 ;;
        https://*) url=$1; shift ;;
        *) shift ;;
    esac
done
releases='https://github.com/PHPCraftdream/ssjack/releases'
case "$url" in
    "$releases/latest") printf '%s' "$releases/tag/$SSJACK_RELEASE_TAG" ;;
    "$releases/download/$SSJACK_RELEASE_TAG/"*) cp "$SSJACK_RELEASE_ASSETS/${url##*/}" "$out" ;;
    *) exit 22 ;;
esac
MOCK
chmod +x "$temporary/tools/curl"
export PATH="$temporary/tools:$PATH"

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$assets" && sha256sum --check --strict SHA256SUMS)
else
    (cd "$assets" && shasum -a 256 --check SHA256SUMS)
fi
sh "$assets/install.sh" --install-dir "$temporary/latest"
sh "$assets/install.sh" --version "$SSJACK_RELEASE_TAG" --install-dir "$temporary/tagged"
for installed in "$temporary/latest/ssjack" "$temporary/tagged/ssjack"; do
    identity="$("$installed" --version)"
    printf '%s\n' "$identity"
    # The system runs a binary for another processor too, so the name must say it.
    case "$identity" in "ssjack $SSJACK_RELEASE_TAG (commit $commit; $target; "*) ;; *) printf 'Wrong build identity, want %s.\n' "$target" >&2; exit 1 ;; esac
    "$installed" --licenses > "$temporary/licenses"
    {
        printf 'ssjack\nLicense expression: MIT OR Apache-2.0\nChoose either project license; third-party terms remain applicable.\n\n'
        cat "$root/LICENSE-MIT"; echo
        cat "$root/LICENSE-APACHE"; echo
        cat "$root/THIRD_PARTY_NOTICES.md"
    } > "$temporary/expected-licenses"
    cmp "$temporary/expected-licenses" "$temporary/licenses" || { printf 'The licence text differs from the source.\n' >&2; exit 1; }
done
printf 'The release files install and start on this computer.\n'
