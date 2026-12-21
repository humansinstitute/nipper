#!/bin/zsh -ef
umask 077
cd "${0:A:h}"
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset NIPPER_ADMIN NIPPER_SOCKET
label=local.nipper.preview
domain=gui/$UID
app="$HOME/Applications/Nipper.app"
bin="$app/Contents/MacOS"
cli="$HOME/.local/bin/nipper"
plist="$HOME/Library/LaunchAgents/$label.plist"
run="$HOME/.nipper-preview"
[[ $UID != 0 && $HOME == /* && ${#run} -lt 90 ]] || exit 1
[[ $# == 0 || ( $# == 1 && $1 == --check ) ]] || exit 1
for parent in "$HOME/Applications" "$HOME/.local" "$HOME/.local/bin" "$HOME/Library" "$HOME/Library/LaunchAgents"; do
    [[ ! -L $parent && ( ! -e $parent || -d $parent ) ]] || exit 1
done
for item in "$app" "$cli" "$plist" "$run"; do
    if [[ -e $item || -L $item ]]; then
        echo "Refusing to replace $item. See MACOS.md."
        exit 1
    fi
done
if [[ ${1:-} == --check ]]; then
    echo "Destination paths are clear. No changes made."
    exit 0
fi
launchctl print "$domain" >/dev/null
if launchctl print "$domain/$label" >/dev/null 2>&1; then
    echo "Already running. See MACOS.md before replacing."
    exit 1
fi
codesign --verify --deep --strict Nipper.app
mkdir -p "${app:h}" "${cli:h}" "${plist:h}"
mkdir "$run"
ditto Nipper.app "$app"
codesign --verify --deep --strict "$app"
ln -s "$bin/nipper" "$cli"
plutil -create xml1 "$plist"
plutil -insert Label -string "$label" "$plist"
plutil -insert ProgramArguments -array "$plist"
plutil -insert ProgramArguments.0 -string "$bin/nipperd" "$plist"
plutil -insert ProgramArguments.1 -json '"--login-memory"' "$plist"
plutil -insert EnvironmentVariables -dictionary "$plist"
plutil -insert EnvironmentVariables.NIPPER_SOCKET -string "$run/exec.sock" "$plist"
plutil -insert EnvironmentVariables.NIPPER_ADMIN -string "$run/admin.sock" "$plist"
plutil -insert RunAtLoad -bool YES "$plist"
plutil -insert KeepAlive -bool YES "$plist"
plutil -insert Umask -integer 63 "$plist"
plutil -lint "$plist"
launchctl bootstrap "$domain" "$plist"
for i in {1..50}; do
    if echo '{"op":"status"}' | "$cli" admin >/dev/null 2>&1; then
        echo "Memory-only preview running. CLI at $cli"
        open "$app"
        exit 0
    fi
    sleep 0.2
done
echo "Service unavailable. Check launchctl print $domain/$label and MACOS.md."
exit 1
