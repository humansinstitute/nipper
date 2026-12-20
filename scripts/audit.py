"""Run from repository root. Supply local deny strings one per line on stdin."""
import pathlib
import re
import subprocess as sp
import sys

deny = [line.strip().lower() for line in sys.stdin.buffer if line.strip()]
if not deny:
    raise SystemExit('Provide a nonblank private deny list on stdin')
patterns = re.compile(rb'/(?:users|home|private/var/folders)/[\w.-]+|nsec1[a-z0-9]{58}|'
                      rb'npub1[a-z0-9]{58}|[\w.+-]{1,64}@[\w.-]+\.[a-z]{2,}|'
                      rb'gh[pousr]_[a-z0-9]{30,}|github_pat_[a-z0-9_]{40,}|'
                      rb'-----begin [a-z ]*private key-----', re.I)
# Reproducible test signer in tests/demo.rs
fixture = b'npub1rwzv24nmzfjypx2a8m264ws9vh' + b't3uxp5vpypnluuzl67n4waq78suk0wul'
issues = set()


def check(name, data):
    # Public assembly attribution and CA subject embedded by ring/webpki.
    if isinstance(name, pathlib.Path) and name.name == 'nipperd':
        data = data.replace(b'appro@' + b'openssl.org', b'')
        data = data.replace(b'info@' + b'e-szigno.hu', b'')
    data = data.lower().replace(fixture, b'').replace(b'release@example.invalid', b'')
    if patterns.search(data) or any(word in data for word in deny):
        issues.add(str(name))


def git(*args):
    return sp.check_output(['git', *args])


if len(sys.argv) == 1:
    sp.run(['gitleaks', 'git', '--redact', '--log-opts=--all', '.'], check=True)
    check('refs', git('for-each-ref', '--format=%(refname)'))
    objects = git('cat-file', '--batch-all-objects', '--batch-check=%(objectname)').splitlines()
    for oid in objects:
        check(oid.decode(), git('cat-file', '-p', oid))
    print(len(objects), 'Git objects checked')
else:
    for root in sys.argv[1:]:
        sp.run(['gitleaks', 'dir', '--redact', root], check=True)
        for f in pathlib.Path(root).rglob('*'):
            if f.is_symlink():
                raise SystemExit('Unexpected symlink')
            check(f, str(f.relative_to(root)).encode())
            if f.is_file():
                check(f, f.read_bytes())
if issues:
    raise SystemExit('Privacy review required for ' + ', '.join(sorted(issues)))
