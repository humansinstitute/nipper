# Mac preview releases

**Trusted agents and CLIs only. Same-user processes can administer the vault. Use disposable credentials only. Wildcards can redirect credentials or execute code.**

Use a clean, reviewed Git repository on an Apple silicon Mac with Xcode command line tools, Rust 1.98, Node 22.12+ with npm, Python 3 and Gitleaks 8. Use a trusted checkout without local build overrides. Keep private records outside Git. Inspect all refs, author and committer metadata, tags, filenames, fixtures, dependency changes and signing information. Use a separate new repository populated from an audited tree if historical metadata is private. Never attach private history to the distribution repository. Use a public project identity for both Git roles and UTC dates.

Match the numeric version in both Cargo manifests and desktop/tauri.conf.json. Refresh both Cargo locks and commit reviewed inputs. Set NIPPER_DENY_FILE to an absolute path to a required, readable, nonempty private file with local names, hostnames, account IDs and domains, one per line. Run `scripts/release.sh`. It checks Git objects and unpacked files, runs locked builds and tests, signs ad hoc and produces a versioned ZIP and SHA256SUMS under release/. Existing versions are preserved. Builds are repeatable but timestamps and signatures can change the digest. Scanning is heuristic. Review archive contents, executable strings and install, CLI, menu, restart and removal on a disposable account before distribution.

Ad hoc signing supplies no verified publisher identity or notarization. For general distribution arrange Developer ID Application signing of nested executables then the bundle with hardened runtime and timestamp. Notarize, staple and validate before repeating archive, privacy, checksum and clean Mac tests. Review signing metadata for public disclosure.

Only after publication approval, in the clean public repository with the reviewed matching tag already on GitHub, prepare a draft. Confirm the repository, tag target and asset digest before running. The command uploads assets.

```sh
version=$(plutil -extract version raw desktop/tauri.conf.json)
cd "release/v$version"
shasum -a 256 -c SHA256SUMS &&
gh release create "v$version" --verify-tag --draft --prerelease \
  --title "Nipper $version" --notes "Apple silicon memory-only preview. Ad hoc signed, unnotarized. Trusted agents and CLIs with disposable credentials only. Same-user admin access. Wildcards can redirect secrets or run code." \
  "Nipper-$version-macos-arm64.zip" SHA256SUMS
```
