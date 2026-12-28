#!/bin/sh
# Build the separate optional CAPEv2 integration bundle for Kraken.
# It contains no ISO, no VM image and no Aegis/Kraken server payload.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
VERSION="${VERSION:-5.0.0}"
OUT_DIR="${OUT_DIR:-$ROOT/dist}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

BUNDLE="$STAGE/aegis-cape-${VERSION}"
mkdir -p "$BUNDLE"
cp "$ROOT/packaging/cape/README.md" "$BUNDLE/README.md"
cp "$ROOT/packaging/cape/install.sh" "$BUNDLE/install.sh"
cp "$ROOT/packaging/cape/attach-kraken.sh" "$BUNDLE/attach-kraken.sh"
cp "$ROOT/packaging/cape/preflight.sh" "$BUNDLE/preflight.sh"
cp "$ROOT/packaging/cape/cape.env.example" "$BUNDLE/cape.env.example"
cp "$ROOT/docs/KRAKEN_DETONATION.md" "$BUNDLE/KRAKEN_DETONATION.md"
chmod 0755 "$BUNDLE/install.sh" "$BUNDLE/attach-kraken.sh" "$BUNDLE/preflight.sh"
( cd "$BUNDLE" && find . -maxdepth 1 -type f ! -name SHA256SUMS -print0 \
    | sort -z | xargs -0 sha256sum > SHA256SUMS )

mkdir -p "$OUT_DIR"
tar -C "$STAGE" -czf "$OUT_DIR/aegis-cape-${VERSION}.tar.gz" "aegis-cape-${VERSION}"
( cd "$OUT_DIR" && sha256sum "aegis-cape-${VERSION}.tar.gz" \
    > "aegis-cape-${VERSION}.tar.gz.sha256" )
echo "cape bundle: $OUT_DIR/aegis-cape-${VERSION}.tar.gz"
