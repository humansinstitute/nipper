# Nipper on Apple silicon

**Trusted agents and trusted CLIs only. Never use real credentials. Wildcard grants can redirect secrets or execute code.**

This experimental per-user installation is for disposable data only. Any process with your account privileges can use the admin socket, replace the software or inspect memory. Keep untrusted agents away. No key is stored and no disk vault opens. Restart, logout or crash loses all credentials, rules and audit entries.

## Install

Use a trusted local build. Check the ZIP against a separately trusted checksum with `shasum -a 256 -c SHA256SUMS`, then extract it and run Install.command from the extracted folder in your logged-in desktop session. No sudo. The app is ad hoc signed. Gatekeeper can block downloaded builds. Build from reviewed source if blocked. Keep macOS protections enabled.

The installer refuses existing destinations. It copies Nipper.app to ~/Applications, links ~/.local/bin/nipper and registers local.nipper.preview at login. Launch the desktop manually after future logins. The menu bar shows ● when the execution service responds and ○ when unavailable, polling every five seconds. Show Nipper restores a minimized window. Quit desktop leaves the service running. Use Reload & reset draft after service changes.

Check the default preview in a shell without NIPPER_ADMIN or NIPPER_SOCKET overrides. Explicit socket settings select manual operation instead.

```sh
echo '{"op":"status"}' | ~/.local/bin/nipper admin
~/.local/bin/nipper prepare list
launchctl print "gui/$(id -u)/local.nipper.preview"
```

## Set up

Save a disposable secret named tokenA, add an agent npub and create a template such as caprover-a. Set the trusted canonical executable path and enter `CAPROVER_APP_TOKEN=<tokenA> caprover *`. Add an exact permission, review all executable fingerprints and apply. Simulate before use. A final * grants every following argument, including dangerous options. Use only reviewed tools with trusted destinations. Same-user processes and CLI children can access the admin socket and network.

Prepare each command with `nipper prepare caprover-a -- deploy -a web` or `nipper prepare describe caprover-a`. Sign the returned event externally, preserving all tags. Run the same command without prepare and pipe the Nostr authorization header value to stdin. Child output is suppressed by default. Return trusted stdout enables up to 64 KiB of UTF-8 text in JSON with exact injected secrets masked. Partial, encoded and derived secrets can leak. Stderr stays suppressed. The CLI preserves the child exit code.

## Remove or upgrade

Run `./Install.command --check` to check destination conflicts without installing. There is no in-place upgrade. Preserve the old package and any manual vault and key separately. Version 0.2 rejects 0.1 vaults. Use a new path and key and recreate permissions from default deny. For rollback, stop and remove the new preview as below and reinstall the saved old package. Memory contents cannot be restored.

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
