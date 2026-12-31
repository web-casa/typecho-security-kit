#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${TYPECHO_CORES_DIR:-$ROOT/.cache/typecho-cores}"
SIBLING_CACHE="${TYPECHO_SHARED_CACHE:-$(dirname "$ROOT")/sitemap/.cache/typecho-cores}"
mkdir -p "$CACHE_DIR"

REFS=("v1.2.1" "v1.3.0" "master")
if [ "$#" -gt 0 ]; then
    REFS=("$@")
fi

link_plugin() {
    local target="$1"
    mkdir -p "$target/usr/plugins"
    ln -sfn "$ROOT" "$target/usr/plugins/SecurityKit"
}

sha_for_ref() {
    local ref="$1"
    case "$ref" in
        v1.2.1) echo "${TYPECHO_SHA_V121:-}" ;;
        v1.3.0) echo "${TYPECHO_SHA_V130:-}" ;;
        master) echo "${TYPECHO_SHA_MASTER:-}" ;;
        *) echo "" ;;
    esac
}

download_ref() {
    local ref="$1"
    local target="$CACHE_DIR/$ref"
    local sha_file="$target/.typecho-ref-sha"

    if [ -f "$target/var/Typecho/Common.php" ] && [ -f "$sha_file" ]; then
        echo "[typecho-cores] reusing cached $ref ($(cat "$sha_file"))"
        link_plugin "$target"
        return 0
    fi

    # Opportunistically seed from sibling local cache when offline/present.
    if [ -f "$SIBLING_CACHE/$ref/var/Typecho/Common.php" ] && [ -f "$SIBLING_CACHE/$ref/.typecho-ref-sha" ]; then
        echo "[typecho-cores] seeding $ref from sibling cache ($SIBLING_CACHE/$ref) ..."
        local tmp_dir
        tmp_dir="$(mktemp -d "$CACHE_DIR/.tmp-${ref}-XXXXXX")"
        cp -a "$SIBLING_CACHE/$ref/." "$tmp_dir/"
        rm -f "$tmp_dir/usr/plugins/Sitemap" "$tmp_dir/usr/plugins/SitemapExpert"
        rm -rf "$target"
        mv "$tmp_dir" "$target"
        link_plugin "$target"
        echo "[typecho-cores] seeded $ref ($(cat "$sha_file"))"
        return 0
    fi

    echo "[typecho-cores] downloading typecho/typecho@$ref ..."
    local tmp_dir
    tmp_dir="$(mktemp -d "$CACHE_DIR/.tmp-${ref}-XXXXXX")"

    local sha
    sha="$(sha_for_ref "$ref")"
    if [ -z "$sha" ] && command -v curl >/dev/null 2>&1; then
        sha="$(curl -fsSL "https://api.github.com/repos/typecho/typecho/commits/${ref}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["sha"])' 2>/dev/null || true)"
    fi
    local archive_ref="${sha:-$ref}"
    local url="https://codeload.github.com/typecho/typecho/tar.gz/${archive_ref}"
    if ! curl -fsSL "$url" | tar -xz -C "$tmp_dir" --strip-components=1; then
        rm -rf "$tmp_dir"
        echo "[typecho-cores] ERROR: failed to download $url" >&2
        exit 1
    fi

    if [ ! -f "$tmp_dir/var/Typecho/Common.php" ]; then
        rm -rf "$tmp_dir"
        echo "[typecho-cores] ERROR: invalid archive for $ref" >&2
        exit 1
    fi

    echo "${sha:-$ref}" > "$tmp_dir/.typecho-ref-sha"
    rm -rf "$target"
    mv "$tmp_dir" "$target"
    link_plugin "$target"
    echo "[typecho-cores] ready $ref (${sha:-$ref})"
}

for ref in "${REFS[@]}"; do
    download_ref "$ref"
done
