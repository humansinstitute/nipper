#!/bin/bash
# Exercise only the installer's read-only path checks in a disposable home.
set -eu
cd "$(dirname "$0")/.."
export HOME
HOME=$(mktemp -d /tmp/nipper-check.XXXXXXXX)
trap 'rm -rf "$HOME"' EXIT
check() { zsh -ef scripts/Install.command --check; }
check
mkdir -p "$HOME/Applications" "$HOME/.local/bin" "$HOME/Library/LaunchAgents"
for target in Applications/Nipper.app .local/bin/nipper Library/LaunchAgents/local.nipper.preview.plist .nipper-preview; do
    echo preserved > "$HOME/$target"
    if check; then exit 1; fi
    grep -qx preserved "$HOME/$target"
    rm "$HOME/$target"
    ln -s missing "$HOME/$target"
    if check; then exit 1; fi
    test -L "$HOME/$target"
    unlink "$HOME/$target"
done
check
