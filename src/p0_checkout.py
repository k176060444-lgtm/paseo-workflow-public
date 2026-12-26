"""Fixed, non-model Git operations for an exclusively allocated P0 scratch directory."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys

LEGACY_BUNDLE_BYTES = 512 * 1024
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
OID = re.compile(r'[0-9a-f]{40}')
HEX = re.compile(r'[0-9a-f]{64}')
ROOT = re.compile(r'paseo-p0-[0-9a-f]{32}')
NONCE = re.compile(r'[0-9a-f]{32}')
FORBIDDEN = {b'.opencode', b'opencode.json', b'opencode.jsonc', b'.paseo', b'.git'}
OPENCODE_PROJECT_CACHE = '.git/opencode'


def require(condition):
    if not condition:
        raise ValueError('checkout invariant failed')


class CheckoutChanged(ValueError):
    pass


def linux_write_privilege():
    with Path('/proc/self/status').open(encoding='ascii') as lines:
        value = next((line.split(':', 1)[1].strip() for line in lines if line.startswith('CapEff:')), '')
    require(re.fullmatch(r'[0-9a-fA-F]{16}', value))
    return os.geteuid(), bool(int(value, 16) & (1 << 1))  # CAP_DAC_OVERRIDE


def git(root, checkout, *args):
    executable = '/usr/bin/git' if os.name == 'posix' else shutil.which('git')
    require(executable and Path(executable).is_absolute())
    env = {k: os.environ[k] for k in ('SYSTEMROOT', 'WINDIR', 'TEMP', 'TMP') if k in os.environ}
    env.update(HOME=str(root), GIT_CONFIG_NOSYSTEM='1',
               GIT_CONFIG_GLOBAL=str(root / 'unused-global-config'),
               GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1',
               GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0', GIT_ALLOW_PROTOCOL='file',
               PATH='/usr/bin:/bin' if os.name == 'posix' else str(Path(executable).parent))
    proc = subprocess.run([executable, '--no-optional-locks', '-c', 'core.autocrlf=false',
                           '-c', 'core.fsmonitor=false', '-c', f'core.hooksPath={root / "unused-hooks"}',
                           *args], cwd=checkout, env=env, input=b'', capture_output=True, timeout=20)
    require(proc.returncode == 0 and len(proc.stdout) <= 2 * 1024 * 1024)
    return proc.stdout


def validate_root(root, checkout):
    require(root.is_absolute() and ROOT.fullmatch(root.name) and root.resolve(strict=True) == root)
    require(Path.cwd().resolve() == checkout and checkout.resolve(strict=True) == checkout)
    for directory in (root, checkout):
        st = directory.lstat()
        require(stat.S_ISDIR(st.st_mode))
        if os.name == 'posix':
            require(st.st_uid == os.geteuid())
    for name in ('unused-global-config', 'unused-hooks'):
        require(not os.path.lexists(root / name))


def read_verified_file(filename, limit):
    st = filename.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= limit)
    with filename.open('rb') as f:
        data = f.read(limit + 1)
    require(len(data) == st.st_size)
    return data


SNAPSHOT_KEYS = ('originalBaselineSha', 'originalFinalSha', 'originalTreeSha',
                 'snapshotBaselineSha', 'snapshotFinalSha', 'snapshotBaselineTreeSha')


def transfer_manifest(root, expected, commit, tree, bundle_hash):
    data = read_verified_file(root / 'transfer.json', MAX_MANIFEST_BYTES)
    require(hashlib.sha256(data).hexdigest() == expected)
    info = json.loads(data)
    require(isinstance(info, dict) and info['schema'] == 'PASEO_BUNDLE_V1' and
            info['tree'] == tree and info['bundleSha256'] == bundle_hash and info['outboundPolicy'] == 'allow')
    require(type(info['byteLength']) is int and type(info['maxBundleBytes']) is int and
            0 < info['byteLength'] <= info['maxBundleBytes'] <= MAX_BUNDLE_BYTES)
    rules = info['excludePaths']
    require(isinstance(rules, list) and all(isinstance(rule, str) for rule in rules))
    mode = info['transportMode']
    if mode == 'snapshot_delta':
        require(all(isinstance(info[k], str) and OID.fullmatch(info[k]) for k in SNAPSHOT_KEYS) and
                info['snapshotFinalSha'] == commit and info['snapshotBaselineSha'] != commit and
                info['targetCommit'] == info['originalFinalSha'])
        omitted = info['excludedPaths']
        require(set(omitted) == {'baseline', 'final'} and all(isinstance(v, list) and
                all(isinstance(p, str) for p in v) for v in omitted.values()))
        require(bool(rules) or (tree == info['originalTreeSha'] and not any(omitted.values())))
    else:
        require(mode == 'full_history' and info['targetCommit'] == commit and not rules and
                not any(key in info for key in (*SNAPSHOT_KEYS, 'excludedPaths')))
    return info


def verify_snapshot(root, checkout, info):
    before, after = info['snapshotBaselineSha'], info['snapshotFinalSha']
    ancestry = git(root, checkout, 'rev-list', '--parents', after).splitlines()
    require(ancestry == [f'{after} {before}'.encode('ascii'), before.encode('ascii')])
    measured = git(root, checkout, 'rev-parse', '--verify', before + '^{tree}').strip().decode('ascii')
    require(measured == info['snapshotBaselineTreeSha'])
    verify_tree_entries(root, checkout, before)
    # A fresh allocation contains only objects from this bundle. Reject any
    # extra commit even when it is unreachable from the advertised head.
    objects = git(root, checkout, 'cat-file', '--batch-all-objects',
                  '--batch-check=%(objecttype) %(objectname)').splitlines()
    require({line[7:] for line in objects if line.startswith(b'commit ')} == {before.encode(), after.encode()})


def verify_tree_entries(root, checkout, commit):
    for item in git(root, checkout, 'ls-tree', '-r', '-z', commit).split(b'\0'):
        if not item:
            continue
        metadata, filename = item.split(b'\t', 1)
        require(metadata.split(b' ', 1)[0] in (b'100644', b'100755'))
        require(not (FORBIDDEN & set(filename.lower().split(b'/'))))


def opencode_project_cache(root, checkout, entry, info, device, uid, linux):
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_dev == device
            and info.st_size == 40 and (not linux or info.st_uid == uid and not stat.S_IMODE(info.st_mode) & ~0o644)):
        raise CheckoutChanged('invalid OpenCode project ID cache file')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    with os.fdopen(os.open(entry, flags), 'rb') as stream:
        require(os.path.samestat(info, os.fstat(stream.fileno())))
        content = stream.read(41)
    roots = sorted(git(root, checkout, 'rev-list', '--max-parents=0', 'HEAD').splitlines())
    if not roots or content != roots[0] or not OID.fullmatch(content.decode('ascii', errors='replace')):
        raise CheckoutChanged('OpenCode cache does not match the first root commit')
    return {'path': OPENCODE_PROJECT_CACHE, 'size': len(content),
            'projectId': content.decode('ascii'), 'sha256': hashlib.sha256(content).hexdigest()}


def checkout_protection(root, checkout, *, seal):
    linux = sys.platform == 'linux'
    uid, override = linux_write_privilege() if linux else (None, False)
    entries = [checkout]

    def walk_error(error):
        raise error

    for directory, dirs, files in os.walk(checkout, followlinks=False, onerror=walk_error):
        entries.extend(Path(directory) / name for name in dirs + files)
        require(len(entries) <= 20000)
    fingerprint = hashlib.sha256()
    device = checkout.lstat().st_dev
    mode_bits_read_only = linux
    writable = 0
    git_directory_sha = None
    cache = None
    for entry in sorted(entries):
        info = entry.lstat()
        relative = entry.relative_to(checkout).as_posix()
        if relative == OPENCODE_PROJECT_CACHE:
            if seal:
                raise CheckoutChanged('OpenCode cache present before review')
            cache = opencode_project_cache(root, checkout, entry, info, device, uid, linux)
            continue
        require(info.st_dev == device and ((stat.S_ISREG(info.st_mode) and info.st_nlink == 1) or stat.S_ISDIR(info.st_mode)))
        if linux:
            require(info.st_uid == uid)
            if seal:
                entry.chmod(stat.S_IMODE(info.st_mode) & ~0o222)
                info = entry.lstat()
            mode_bits_read_only &= not bool(info.st_mode & 0o222)
            writable += int(os.access(entry, os.W_OK, effective_ids=True))
        else:
            writable += int(os.access(entry, os.W_OK))
        # Preserve inode, ownership and permission checks for every protected entry.
        identity = (relative, info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink)
        row = (*identity, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if relative == '.git':
            # A cache appearing here can update its parent's allocation size and timestamps.
            # Report the full parent fingerprint separately so callers can require it otherwise.
            git_directory_sha = hashlib.sha256(json.dumps(row, separators=(',', ':')).encode('ascii')).hexdigest()
            row = identity
        fingerprint.update(json.dumps(row, separators=(',', ':')).encode('ascii') + b'\n')
    require(git_directory_sha is not None)
    return {'platform': sys.platform, 'effectiveUid': uid, 'capDacOverride': override,
            'chmodApplied': linux and seal, 'modeBitsReadOnly': mode_bits_read_only,
            'entryCount': len(entries) - int(cache is not None), 'writableEntries': writable,
            'fingerprintSha256': fingerprint.hexdigest(), 'gitDirectorySha256': git_directory_sha,
            'openCodeProjectCache': cache}


def work(operation, root, checkout, commit, tree, expected_hash, expected_fingerprint, transfer_hash=None):
    validate_root(root, checkout)
    if operation == 'prepare':
        require({p.name for p in root.iterdir()} == {'checkout', 'controller.py'} and not any(checkout.iterdir()))
        script = root / 'controller.py'
        require(stat.S_ISREG(script.lstat().st_mode) and script.lstat().st_nlink == 1)
        if os.name == 'posix':
            root.chmod(0o700)
            checkout.chmod(0o700)
        return {'prepared': True}
    bundle_hash = None
    bundle = root / 'target.bundle'
    transfer = transfer_manifest(root, transfer_hash, commit, tree, expected_hash) if transfer_hash else None
    if transfer or operation == 'import':
        data = read_verified_file(bundle, transfer['maxBundleBytes'] if transfer else LEGACY_BUNDLE_BYTES)
        actual_hash = hashlib.sha256(data).hexdigest()
        require(actual_hash == expected_hash and (not transfer or len(data) == transfer['byteLength']))
        bundle_hash = actual_hash if operation == 'import' else None
    if operation == 'import':
        require(not any(checkout.iterdir()))
        git(root, checkout, 'init', '-q', '--template=')
        git(root, checkout, 'bundle', 'verify', str(bundle))
        require(git(root, checkout, 'bundle', 'list-heads', str(bundle)).strip() == (commit + ' HEAD').encode())
        git(root, checkout, 'bundle', 'unbundle', str(bundle))
        require(git(root, checkout, 'rev-parse', '--verify', commit + '^{tree}').strip().decode('ascii') == tree)
        verify_tree_entries(root, checkout, commit)
        git(root, checkout, 'checkout', '--quiet', '--detach', commit)
    else:
        require(operation == 'readback' and (checkout / '.git').is_dir())
    if transfer and transfer['transportMode'] == 'snapshot_delta':
        verify_snapshot(root, checkout, transfer)
    protection = checkout_protection(root, checkout, seal=operation == 'import')
    if operation == 'readback' and protection['fingerprintSha256'] != expected_fingerprint:
        raise CheckoutChanged('checkout changed before final Git readback')
    head = git(root, checkout, 'rev-parse', '--verify', 'HEAD').strip().decode('ascii')
    measured_tree = git(root, checkout, 'rev-parse', '--verify', 'HEAD^{tree}').strip().decode('ascii')
    status = git(root, checkout, 'status', '--porcelain=v1', '-z', '--untracked-files=all', '--ignored=matching')
    no_remotes = not git(root, checkout, 'remote')
    require(head == commit and measured_tree == tree and not status and no_remotes)
    after_git = checkout_protection(root, checkout, seal=False)
    for field in ('fingerprintSha256', 'gitDirectorySha256', 'openCodeProjectCache'):
        if protection[field] != after_git[field]:
            raise CheckoutChanged('checkout changed during Git readback')
    proof = {}
    if transfer:
        proof['transfer'] = {'manifestSha256': transfer_hash, 'bundleSha256': actual_hash,
                             **{k: transfer[k] for k in SNAPSHOT_KEYS if k in transfer}}
    return {'head': head, 'tree': measured_tree, 'clean': not status, 'noRemotes': no_remotes, **proof,
            'porcelainEntries': status.count(b'\0'), 'protection': protection,
            'writeAccessBlocked': protection['writableEntries'] == 0, 'bundleSha256': bundle_hash,
            'bundleVerifyExit': 0 if operation == 'import' else None}


def make_allocation_removable(root, checkout, commit, tree, bundle_hash, fingerprint, transfer_hash):
    # Execute only after the review was sealed and the exact Agent was removed.
    if sys.platform == 'linux':
        with Path('/proc/self/mountinfo').open(encoding='utf8') as mounts:
            for line in mounts:
                target = line.split()[4]
                require(target != str(root) and not target.startswith(str(root) + '/'))
    proof = work('readback', root, checkout, commit, tree, bundle_hash, fingerprint, transfer_hash)
    for entry in root.iterdir():
        if entry == checkout:
            continue
        name = entry.name
        require(name in {'controller.py', 'target.bundle'} or (transfer_hash and name == 'transfer.json') or
                re.fullmatch(r'(prepare|import|readback)-[0-9a-f]{32}\.json', name))
        info = entry.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_dev == root.stat().st_dev)
    if sys.platform == 'linux':
        # The daemon's native recursive removal needs owner write permission on
        # its own directories. Do not rewrite tracked bytes or remove anything here.
        for directory, _, _ in os.walk(checkout, followlinks=False):
            entry = Path(directory)
            info = entry.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid())
            entry.chmod(stat.S_IMODE(info.st_mode) | stat.S_IWUSR)
    return proof


def main():
    operation, raw_root, nonce, commit, tree, expected_hash, expected_fingerprint, *optional = sys.argv[1:]
    require(not optional or len(optional) == 1 and HEX.fullmatch(optional[0]))
    transfer_hash = optional[0] if optional else None
    require(operation in {'prepare', 'import', 'readback', 'cleanup-prepare'} and NONCE.fullmatch(nonce)
            and OID.fullmatch(commit) and OID.fullmatch(tree) and HEX.fullmatch(expected_hash))
    require(HEX.fullmatch(expected_fingerprint) if operation in {'readback', 'cleanup-prepare'} else expected_fingerprint == '-')
    root = Path(raw_root)
    checkout = root / 'checkout'
    validate_root(root, checkout)
    receipt = root / (operation + '-' + nonce + '.json')
    try:
        if operation == 'cleanup-prepare':
            proof = make_allocation_removable(root, checkout, commit, tree, expected_hash, expected_fingerprint, transfer_hash)
        else:
            proof = work(operation, root, checkout, commit, tree, expected_hash, expected_fingerprint, transfer_hash)
        result = {'ok': True, **proof}
    except CheckoutChanged:
        result = {'ok': False, 'errorCode': 'CHECKOUT_CHANGED'}
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        result = {'ok': False}
    # The daemon can poll immediately. Publish complete bytes without replacing
    # a receipt that might already exist after an ambiguous RPC outcome.
    pending = receipt.with_suffix('.pending')
    with pending.open('x', encoding='ascii') as output:
        json.dump({'operation': operation, 'nonce': nonce, **result}, output, separators=(',', ':'))
        output.flush()
        os.fsync(output.fileno())
    os.link(pending, receipt)
    pending.unlink()
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    sys.exit(main())
