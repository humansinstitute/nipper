# Nipper 0.1

Apple silicon users can [install the memory-only Mac preview](MACOS.md). See [release instructions](RELEASE.md) for local builds.
Grant a Nostr identity one specific use of a credential. An external signer authorizes exact CLI arguments. A local Rust daemon verifies the event, applies allow/deny rules and makes a fixed HTTPS call. Agents get a success result or a generic error. No shell, subprocess, arbitrary flags, sign-in service, relay or live approval prompt is involved.

**Experimental.** Use disposable data pending independent review and platform testing. Anyone controlling the service account, administrator, system or desktop can access secrets. A different Unix user and a restricted execution socket are essential for untrusted agents.

## Quickstart without provider access

Use a recent stable Rust toolchain (Rust 1.92 or newer for the desktop). From this directory run

```sh
cargo test --locked -- --nocapture
cargo build --locked
```

The disposable demo starts the real daemon, imports a reviewed policy, simulates access and pipes a test signature through the CLI. The signed CLI example deliberately targets a denied repo. Separate daemon tests run successful signed requests against loopback mocks for both providers. Dependency installation may require network access. Only test code contains a signer or mock destination override.

For a local hands-on session, use one trusted shell with jq. The example signer is **publicly reproducible**. Never grant the example identity a real credential.

```sh
umask 077
runtime=$(mktemp -d /tmp/nipper.XXXXXXXX)
export NIPPER_ADMIN="$runtime/admin.sock" NIPPER_SOCKET="$runtime/exec.sock"
export PATH="$PWD/target/debug:$PATH"
nipperd --memory &
daemon=$!
while [ ! -S "$NIPPER_SOCKET" ]; do kill -0 "$daemon" || break; sleep 0.1; done
echo '{"op":"put","id":"demo","value":{"action":"github.repo","token":"disposable"}}' | nipper admin
review=$(jq -c '. + {op:"review"}' examples/disposable.json | nipper admin)
printf '%s\n' "$review" | jq '{before,after}'
```

Inspect the full replacement. If it is correct, activate the exact reviewed list and try the simulator.

```sh
printf '%s\n' "$review" | jq -c '{op:"apply",review,rules:.after}' | nipper admin
jq -c '.rules[0] | {op:"simulate",npub,credential,args:["gh","repo","view","acme/api"]}' examples/disposable.json | nipper admin
# allow. Replace acme/api with acme/private to see deny.
echo '{"op":"status"}' | nipper admin
nipper prepare --credential demo -- gh repo view acme/private
```

### Desktop

Install Node 22.12+ and the [Tauri system prerequisites](https://v2.tauri.app/start/prerequisites/) including WebKitGTK 4.1 on Linux or Xcode command line tools on macOS. Keep the daemon running and launch from the same trusted shell.

```sh
npm ci --ignore-scripts
npm run build
cargo run --locked --manifest-path desktop/Cargo.toml
```

Vault adds and removes credentials. Policies supports editing rules, pasting JSON templates, comparing complete current and proposed lists and activating a reviewed replacement. Simulator checks the active policy only. Activity shows the last 100 execution decisions. Reload discards drafts. Close the app before ending the disposable session.

```sh
kill "$daemon"
wait "$daemon" || true
rm "$runtime/admin.sock" "$runtime/exec.sock"
rmdir "$runtime"
```

## Agent protocol

Give the agent only NIPPER_SOCKET and the CLI. Run prepare, pass its event to your own external signer and pipe one complete Authorization value to the matching exec invocation.

```sh
nipper prepare --credential release -- caprover deploy -a web
# External signer supplies stdin for this command
nipper exec --auth-stdin --credential release -- caprover deploy -a web
```

Prepare fetches a public generation ID via POST /instance. Its output contains body (the exact UTF-8 JSON string) and event (unsigned). The signer should verify the body and tags before adding pubkey, id and Schnorr sig per [NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md). Supply `Nostr <standard-base64-of-signed-event-JSON>` on stdin. Keep this one-use bearer proof out of argv, logs and history. No private key belongs in Nipper.

The [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md) profile requires kind 27235, empty content and exactly one each of u = http://nipper.local/v1/exec, method = POST and payload = lowercase SHA-256 hex of the exact body. This logical URL is used only over the Unix socket. Event time must differ from daemon time by less than 60 seconds. Repeated event IDs fail, including after denial or upstream failure. Identical events in one second collide. A restart or committed admin mutation invalidates prepared bodies. Prepare again after any change. Avoid automatic retries of deployments after ambiguous failures.

HTTP/1.1 accepts one POST per connection with Host nipper.local, Content-Type application/json and Content-Length. Use CRLF and one space after each header colon. No duplicate headers or transfer encoding. Header and body limits are 8192 and 65536 bytes. See [execution schema](schemas/exec.json). The daemon checks signatures before parsing commands.

## Supported operations

| Exact CLI arguments | Action | Credential and result |
| --- | --- | --- |
| `gh repo view owner/repo` | github.repo | GitHub bearer token. GET api.github.com/repos/owner/repo. Reports HTTP 200 access only, including public repositories. |
| `caprover deploy -a web` | caprover.deploy | CapRover session token in x-captain-auth. Sends a version 2 captainDefinitionContent with the configured image to the configured app. Status 101 means deployment accepted, with no claim of completion. |

No upstream content, headers or exception text are returned. Redirects are disabled. Only the administrator sets a CapRover HTTPS origin (canonical, no trailing slash), app and image. Use trusted registry digests and least-privilege provider credentials. A mutable tag can change the code deployed. Treat the deployment environment as sensitive.

Example disposable admin input for CapRover

```json
{"op":"put","id":"release","value":{"action":"caprover.deploy","token":"disposable","origin":"https://captain.example.invalid","app":"web","image":"example/web:demo"}}
```

Use the private socket via `nipper admin` with a single JSON object on stdin. Never put real tokens in command lines or shell history. See [admin requests](schemas/admin.json) and [templates](schemas/template.json). The daemon also validates Bech32 checksums, curve keys, origins and credential references. Remove deletes associated rules. Aliases cannot be overwritten. Only the latest review ticket works, once, against exactly its rules. Empty rules revoke all grants. Up to 64 credentials and 128 rules are supported.

Rules require one exact npub, credential alias and action. Resource segments use 1–63 lowercase ASCII letters, digits or hyphens, starting with a letter or digit. A whole segment may be * in a rule. GitHub requires two segments, CapRover one. The pinned app must match even under a wildcard. Any matching deny wins independently of order. Everything else defaults to deny.

Read [service and isolation guidance](SERVICE.md) before running beyond the demo.
