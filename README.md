# Nipper 0.2.0

**Trusted agents, trusted CLIs and disposable credentials only.** Same-user processes can administer the service. Any permitted CLI runs with daemon privileges and can read its credentials, files and network. Use a disposable account. Never connect this preview to production, real credentials or untrusted agents.

Nipper runs a fixed executable with administrator-selected secrets and agent-selected arguments. An external signer authorizes each request. There are no approval prompts. The default is deny and any matching deny wins.

## Try it

For Apple silicon see [MACOS.md](MACOS.md). For manual sockets, vaults and migration see [SERVICE.md](SERVICE.md). For builds see [RELEASE.md](RELEASE.md).

Run `cargo test --locked --test demo` with Rust 1.98 on macOS or Linux. The disposable demo installs an unfamiliar test program in a temporary directory, creates two signers, runs A and B with separate tokens plus a shared secret, checks authorization, output suppression, replay, cancellation and repair, then removes its fixtures. It contacts no provider. Test keys are public fixtures.

For a local desktop demo, save a disposable secret named tokenA. Paste [the sample policy](examples/disposable.json) into Review & import. It targets /usr/bin/true and a public fixture identity. Verify the path and SHA-256, review and apply. Simulate `deploy web` and `deploy private web` to see allow and deny. The simulator checks the active policy and executable without running it. Activity shows the latest 100 agent requests in memory.

## Configure

1. Save named secrets under Secrets. Creation and confirmed rotation apply immediately. Rotation shows the affected templates and rules. Remove references before deletion.
2. Add each agent's display name and canonical npub. Keep the signing key outside Nipper.
3. Give each template a public name, identifier and trusted canonical absolute executable path. Enter a whitespace-separated command matching the executable filename. For example, two templates for the same tool could use these commands.

   ```text
   CAPROVER_APP_TOKEN=<tokenA> caprover *
   CAPROVER_APP_TOKEN=<tokenB> caprover *
   ```

   Multiple bindings and fixed arguments are supported, for example `ACCESS_TOKEN=<primary> ACCOUNT_KEY=<second> tool --profile staging * --quiet`. Use uppercase environment identifiers. The single standalone star inserts each supplied argument unchanged, including the subcommand. No shell expansion, quoting or interpolation occurs. Secret references are permitted only as whole environment values. Never paste values into labels, fixed arguments, rules, JSON policy or command lines.
4. Add permissions for one npub and template at a time. Patterns match the complete agent argument vector before insertion. Use a single space between tokens. `list` matches only that one argument. `deploy *` matches bare deploy and any suffix. `deploy -a private *` denies that prefix when configured as deny. A single `*` covers even empty argv. No partial globs. One argument containing a space differs from two arguments. Use JSON arrays in the simulator for this case.
5. Review the entire proposed policy and every executable fingerprint before applying. Compare against independently trusted files. Review replaces the whole draft and apply replaces active policy. Reload discards drafts. Executable changes disable access until approved again. Remove or repair unavailable templates, then review again. Changes to executable dependencies and interpreters are outside the fingerprint.

**Wildcard grants can let an agent redirect credentials, select plugins, write files or run code.** Exact denies do not cover alternate spellings, aliases, reordered options or extra arguments. Prefer exact allows and reviewed wrappers with pinned destinations. Provider permissions still apply. No generic option filter can secure an arbitrary CLI.

## Signed agent requests

Prepare the exact invocation first. Pass the returned event to a trusted external Nostr signer. For each pair below the second command reads a single `Nostr <standard-base64-of-signed-event-JSON>` authorization line from stdin through EOF.

```sh
nipper prepare list
nipper list
nipper prepare describe caprover-a
nipper describe caprover-a
nipper prepare caprover-a -- deploy -a web
nipper caprover-a -- deploy -a web
```

Inspect the body and tags before signing. The CLI reconstructs the exact JSON body with the current service instance. All three operations POST to http://nipper.local/v1/exec over the execution Unix socket. NIP-98 kind 27235 signs empty content, URL, method, SHA-256 payload and a fresh 48-hex nonce tag. Preserve tags exactly. Clock difference must be under 60 seconds. Event IDs are single use. Prepare again after changes, restart or expiry. Only the instance challenge is unauthenticated on this socket.

List and describe return public metadata, usage and matching allow and deny patterns for available authorized templates. They omit paths, injection settings, secrets and other agents. Execution returns JSON with ok and exit. The CLI exits with the child's exit code (128 plus signal on signal termination). Timeout, launch failure, cancellation and refusal return a generic error. A failure does not imply that no side effects occurred.

### Optional command results

By default stdout and stderr are suppressed. For a reviewed read command such as `gh pr list`, enable **Return trusted stdout** on its template or set `"trusted_stdout": true` in policy JSON. Every authorized invocation, including a nonzero exit, can then return a stdout string. Stderr stays suppressed. The daemon captures stdout in a temporary file, masks exact injected secret values and returns null for invalid UTF-8 or output above 65536 bytes before or after masking. It never adds stdout to activity.

**Redaction cannot hide partial, encoded, transformed or derived secrets.** Commands can print unrelated sensitive data or intentionally leak values. Keep output off unless the CLI, options, agent and result are all trusted. Treat output as untrusted data.

## Administration and limits

`nipper admin` accepts one JSON request on private stdin. See [admin](schemas/admin.json), [policy](schemas/policy.json) and [agent body](schemas/exec.json) schemas for structure. The daemon also enforces references, grammar and limits. Use status to inspect secret names, instance, fingerprints, policy and activity. Put creates, rotate requires the current instance, remove rejects referenced names. Review returns before, after, fingerprints and a one-use ticket. Apply requires the same policy and ticket. Simulate takes npub, template and args.

Limits include 64 secrets of 4096 bytes each, 64 templates, 128 agents, 256 rules, policy under 48000 bytes, 64 nonempty arguments of 1024 bytes each without controls and 65536-byte requests. Identifiers start with an ASCII letter or digit and permit letters, digits, underscores and hyphens up to 63 bytes. Template IDs reserve admin, prepare, list and describe.
