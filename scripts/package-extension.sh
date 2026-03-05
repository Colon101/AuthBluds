#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT_DIR/dist"
STAMP="$(date +%Y%m%d-%H%M%S)"
ZIP_NAME="authbluds-firefox-${STAMP}.zip"
LATEST_NAME="authbluds-firefox-latest.zip"

cd "$ROOT_DIR"

npm run build:css >/dev/null

mkdir -p "$OUT_DIR"

if command -v zip >/dev/null 2>&1; then
  zip -qr "$OUT_DIR/$ZIP_NAME" \
    manifest.json \
    popup
else
  python3 - "$ROOT_DIR" "$OUT_DIR/$ZIP_NAME" <<'PY'
import pathlib
import sys
import zipfile

root = pathlib.Path(sys.argv[1])
out_zip = pathlib.Path(sys.argv[2])
targets = [root / "manifest.json", root / "popup"]

with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    for target in targets:
        if target.is_file():
            archive.write(target, target.relative_to(root).as_posix())
            continue

        for file_path in target.rglob("*"):
            if file_path.is_file():
                archive.write(file_path, file_path.relative_to(root).as_posix())
PY
fi

cp "$OUT_DIR/$ZIP_NAME" "$OUT_DIR/$LATEST_NAME"

echo "Created: $OUT_DIR/$ZIP_NAME"
echo "Updated: $OUT_DIR/$LATEST_NAME"
