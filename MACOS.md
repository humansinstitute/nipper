# Nipper on Apple silicon

This experimental per-user installation is for disposable data only. Any process with your account privileges can use the admin socket, replace the software or inspect memory. Keep untrusted agents away. No key is stored and no disk vault opens. Restart, logout or crash loses all credentials, rules and audit entries.

## Install

Use a trusted local build. Check the ZIP against a separately trusted checksum with `shasum -a 256 -c SHA256SUMS`, then extract it and run Install.command from the extracted folder in your logged-in desktop session. No sudo. The app is ad hoc signed. Gatekeeper can block downloaded builds. Build from reviewed source if blocked. Keep macOS protections enabled.

The installer refuses existing destinations. It copies Nipper.app to ~/Applications, links ~/.local/bin/nipper and registers local.nipper.preview at login. Launch the desktop manually after future logins. The menu bar shows ● when the execution service responds and ○ when unavailable, polling every five seconds. Show Nipper restores a minimized window. Quit desktop leaves the service running. Use Reload & reset draft after service changes.

Check the default preview in a shell without NIPPER_ADMIN or NIPPER_SOCKET overrides. Explicit socket settings select manual operation instead.

```sh
echo '{"op":"status"}' | ~/.local/bin/nipper admin
~/.local/bin/nipper prepare --credential demo -- gh repo view acme/api
launchctl print "gui/$(id -u)/local.nipper.preview"
```

## Remove or upgrade

Quit Nipper. These steps discard the preview's in-memory contents. Verify paths belong to this installation first. Stop if unloading fails and the job is still registered.

```sh
launchctl bootout "gui/$(id -u)/local.nipper.preview"
launchctl print "gui/$(id -u)/local.nipper.preview"  # should report missing
```

After confirming the job is absent and no listener remains, remove only the installed files. Move ~/Applications/Nipper.app to Trash in Finder.

```sh
rm "$HOME/Library/LaunchAgents/local.nipper.preview.plist"
link="$HOME/.local/bin/nipper"
[ "$(readlink "$link")" = "$HOME/Applications/Nipper.app/Contents/MacOS/nipper" ] && rm "$link"
dir="$HOME/.nipper-preview"
for sock in "$dir/admin.sock" "$dir/exec.sock"; do
    [ -S "$sock" ] && rm "$sock"
done
rm "$dir/service.lock"
rmdir "$dir"
```

Leave unrelated data, manual vaults and keys untouched. For upgrades install the new package after removal.
