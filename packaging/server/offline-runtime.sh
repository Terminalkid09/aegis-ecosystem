#!/bin/sh
# Runtime helper for package-embedded offline OCI archives.
#
# Sourced by build-server.sh and build-kraken.sh. An offline package stores
# IMAGES_DIR/images.tar.gz plus .sha256 and .images.txt. This helper verifies
# the archive before loading it, refuses a tampered archive, and records the
# verified digest so a restart does not load the archive again.

offline_prepare() {
    images_dir="$1"
    state_dir="$2"
    archive="$images_dir/images.tar.gz"
    marker="$state_dir/offline-images.ok"

    [ -f "$archive" ] || return 1

    if [ ! -f "$archive.sha256" ]; then
        echo "offline images checksum sidecar missing: $archive.sha256" >&2
        return 2
    fi
    if [ ! -f "$archive.images.txt" ]; then
        echo "offline images manifest missing: $archive.images.txt" >&2
        return 2
    fi

    expected="$(awk 'NR==1 {print $1}' "$archive.sha256")"
    if [ -z "$expected" ]; then
        echo "offline images checksum sidecar is empty: $archive.sha256" >&2
        return 2
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive" | awk '{print $1}')"
    else
        echo "sha256sum or shasum is required to verify offline images" >&2
        return 2
    fi
    if [ "$actual" != "$expected" ]; then
        echo "offline images SHA-256 mismatch for $archive (expected $expected, got $actual)" >&2
        return 2
    fi

    loaded=""
    if [ -f "$marker" ]; then
        loaded="$(head -n 1 "$marker" 2>/dev/null || true)"
    fi
    if [ "$loaded" != "$actual" ]; then
        echo "Loading verified offline images from $archive"
        docker load -i "$archive" >/dev/null || return 2
        while read -r _image_id ref; do
            [ -n "${ref:-}" ] || continue
            docker image inspect "$ref" >/dev/null 2>&1 || {
                echo "offline image missing after load: $ref" >&2
                return 2
            }
        done < "$archive.images.txt"
        install -d -m 0755 "$state_dir"
        printf '%s\n' "$actual" > "$marker"
        chmod 0644 "$marker" 2>/dev/null || true
    fi
    return 0
}
