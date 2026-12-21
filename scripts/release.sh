#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -sm) == 'Darwin arm64' && -z $(git status --porcelain) ]]
version=$(plutil -extract version raw desktop/tauri.conf.json)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
for manifest in Cargo.toml desktop/Cargo.toml; do
    grep -Fxq "version=\"$version\"" "$manifest"
done
deny=${NIPPER_DENY_FILE:?Provide an absolute path to a nonempty private deny list}
if [[ "$deny" != /* || ! -f "$deny" || ! -r "$deny" || ! -s "$deny" ]]; then
    echo "Deny list must be a readable nonempty regular file" >&2
    exit 1
fi
python3 scripts/audit.py < "$deny"
npm ci --ignore-scripts --no-audit
npm run build
bash scripts/check-upgrade.sh
export MACOSX_DEPLOYMENT_TARGET=12.0
export CARGO_TARGET_DIR="$PWD/target/mac"
export RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src"
cargo test --locked
cargo build --locked --release
cargo build --locked --release --manifest-path desktop/Cargo.toml
[[ -z $(git status --porcelain) ]]
name=Nipper-$version-macos-arm64
mkdir -p release
stage=$(mktemp -d "$PWD/target/package.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT
app="$stage/$name/Nipper.app"
bin="$app/Contents/MacOS"
mkdir -p "$bin" "$app/Contents/Resources"
cp MACOS.md scripts/Install.command "$stage/$name/"
for tool in nipper nipperd nipper-admin; do
    cp -X "$CARGO_TARGET_DIR/release/$tool" "$bin/"
    strip -x "$bin/$tool"
    codesign --force --sign - "$bin/$tool"
done
info="$app/Contents/Info.plist"
plutil -create xml1 "$info"
plutil -insert CFBundleIdentifier -string local.nipper.admin "$info"
plutil -insert CFBundleName -string Nipper "$info"
plutil -insert CFBundleExecutable -string nipper-admin "$info"
plutil -insert CFBundlePackageType -string APPL "$info"
plutil -insert CFBundleVersion -string "$version" "$info"
plutil -insert CFBundleShortVersionString -string "$version" "$info"
plutil -insert LSMinimumSystemVersion -string "$MACOSX_DEPLOYMENT_TARGET" "$info"
mkdir "$stage/Nipper.iconset"
for size in 16 32 128; do
    sips -z "$size" "$size" desktop/icons/icon.png --out "$stage/Nipper.iconset/icon_${size}x${size}.png" >/dev/null
done
iconutil -c icns "$stage/Nipper.iconset" -o "$app/Contents/Resources/Nipper.icns"
plutil -insert CFBundleIconFile -string Nipper.icns "$info"
codesign --force --sign - "$app"
(cd "$stage" && zip -Xqr "$name.zip" "$name" && unzip -q "$name.zip" -d check)
codesign --verify --deep --strict "$stage/check/$name/Nipper.app"
mkdir "$stage/strings"
for exe in "$stage/check/$name/Nipper.app/Contents/MacOS/"*; do
    nm -ap "$exe" > "$stage/symbols"
    if grep -E '[[:space:]](OSO|SO)[[:space:]]' "$stage/symbols"; then
        echo "Unstripped debug records" >&2
        exit 1
    fi
    strings -a "$exe" > "$stage/strings/$(basename "$exe")"
    test -s "$stage/strings/$(basename "$exe")"
done
python3 scripts/audit.py "$stage/check" "$stage/strings" < "$deny"
(cd "$stage" && shasum -a 256 "$name.zip" > SHA256SUMS && shasum -a 256 -c SHA256SUMS)
mkdir "release/v$version"
mv "$stage/$name.zip" "$stage/SHA256SUMS" "release/v$version/"
