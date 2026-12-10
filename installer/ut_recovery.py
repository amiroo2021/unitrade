"""Offline unified recovery. No signer, service manager, network or bootstrap path."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tempfile

from plugins.trade import execution_owner as authority
from plugins.trade.trade_backend import _latest

# Fixed binary fields, not an archive namespace. Last two absent in manifest-only mode.
MAGIC = b'Unitrade recovery\x00\x01'
LIMITS = (4 << 20, 4096, 32 << 20, 4096, 64 << 10)
HEADER = struct.Struct('>5I')
CONFIG = {'build.json', 'frontends.json', 'installation.json'}
LOCKS = ('owner.lock', 'transition.lock')
STATE = {*LOCKS, 'owner.json', 'operations.jsonl'}


def read_private(path, limit):
    authority.private_dir(path.parent)
    with os.fdopen(authority.open_private(path, os.O_RDONLY), 'rb') as src:
        data = src.read(limit + 1)
    if len(data) > limit:
        raise ValueError('size limit')
    return data


def read_key(path):
    data = read_private(path, 32)
    if len(data) != 32:
        raise ValueError('expected binary AES-256 key')
    return data


@contextmanager
def quiescent(state):
    """Same lock order as backend_admin.restore_legacy, never create missing state."""
    authority.private_dir(state)
    with ExitStack() as stack:
        for name in LOCKS:
            fd = authority.open_private(state / name, os.O_RDONLY)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if {p.name for p in state.iterdir()} != STATE:
            raise ValueError('unrecognized or incomplete state')
        yield


def manifest_ok(data):
    obj = json.loads(data)
    digest = r'[0-9a-f]{40}'
    if (not isinstance(obj, dict) or set(obj) != {'revision', 'root', 'modules'} or
            not re.fullmatch(digest, obj['revision']) or not Path(obj['root']).is_absolute() or
            not isinstance(obj['modules'], dict) or not obj['modules'] or
            not all(re.fullmatch(r'plugins\.trade(?:\.[A-Za-z_]\w*)*', k) and re.fullmatch(digest, v)
                    for k, v in obj['modules'].items())):
        raise ValueError('unsupported build manifest')
    return obj


def check_configuration(manifest, frontend, receipt):
    build = manifest_ok(manifest)
    if not frontend and not receipt:
        return
    policy = json.loads(frontend)
    rec = json.loads(receipt)
    roles = rec['roles']
    hashes = {k: hashlib.sha256(v).hexdigest() for k, v in [('build.json', manifest), ('frontends.json', frontend)]}
    if (set(rec) != {'schema', 'roles', 'revision', 'root', 'python', 'hermes_home', 'hermes_root', 'config', 'units'}
            or type(rec['schema']) is not int or rec['schema'] != 1 or rec['root'] != build['root']
            or rec['revision'] != build['revision'] or rec['config'] != hashes or policy != {'roles': roles}
            or roles != [r for r in ('telegram', 'webtrade', 'webtrade2') if r in roles]
            or not isinstance(rec['units'], dict) or not rec['units']
            or not all(re.fullmatch('[0-9a-f]{64}', v) for v in rec['units'].values())):
        raise ValueError('inconsistent managed configuration')


@contextmanager
def config_lock(cfg):
    authority.private_dir(cfg)
    fd = os.open(cfg, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)  # shared with unitrade_manage.locked
        yield
    finally:
        os.close(fd)


def publish(path, data):
    """Finish the private encrypted file before no-clobber publication."""
    authority.private_dir(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent) as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
        os.link(out.name, path)
    authority.sync_dir(path.parent)


def backup(args):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    state = args.state_dir
    manifest_path = args.manifest or args.config_dir / 'build.json'
    cfg = manifest_path.parent
    for path in (args.archive, args.key_file, manifest_path):
        if path.is_relative_to(state):
            raise ValueError('separate archive, key and manifest from durable state')
    key = read_key(args.key_file)
    with config_lock(cfg), quiescent(state):
        manifest = read_private(manifest_path, LIMITS[0])
        if args.config_dir:
            if {p.name for p in cfg.iterdir()} != CONFIG:
                raise Refusal('incomplete or unrecognized managed configuration')
            frontend = read_private(cfg / 'frontends.json', LIMITS[3])
            receipt = read_private(cfg / 'installation.json', LIMITS[4])
            if not frontend or not receipt:
                raise Refusal('missing managed configuration')
        else:
            if any(os.path.lexists(cfg / n) for n in ('installation.json', 'frontends.json')):
                raise Refusal('use --config-dir for managed installations')
            frontend = receipt = b''
        check_configuration(manifest, frontend, receipt)
        owner = read_private(state / 'owner.json', LIMITS[1])
        journal = read_private(state / 'operations.jsonl', LIMITS[2])
        if not authority.load_owner(state / 'owner.json'):
            raise ValueError('missing owner')
        _latest(state / 'operations.jsonl')  # reject incompatible histories; preserve unknown outcomes verbatim
        if read_private(manifest_path, LIMITS[0]) != manifest:
            raise ValueError('manifest changed during snapshot')
    fields = (manifest, owner, journal, frontend, receipt)
    plain = HEADER.pack(*map(len, fields)) + b''.join(fields)
    nonce = os.urandom(12)
    publish(args.archive, MAGIC + nonce + AESGCM(key).encrypt(nonce, plain, MAGIC))
    return {'result': 'encrypted-backup', 'scope': 'managed configuration and authority' if receipt else 'build manifest and authority only'}


NAMES = ('manifest.evidence', 'owner.evidence', 'history.evidence', 'frontends.evidence', 'installation.evidence')


def decrypt(args):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    prefix = len(MAGIC) + 12
    blob = read_private(args.archive, prefix + 16 + HEADER.size + sum(LIMITS))
    if not blob.startswith(MAGIC) or len(blob) < prefix + 16 + HEADER.size:
        raise ValueError('unsupported envelope')
    try:
        plain = AESGCM(read_key(args.key_file)).decrypt(blob[len(MAGIC):prefix], blob[prefix:], MAGIC)
    except InvalidTag as exc:
        raise ValueError('authentication failed') from exc
    sizes = HEADER.unpack_from(plain)
    if any(n > cap for n, cap in zip(sizes, LIMITS)) or HEADER.size + sum(sizes) != len(plain):
        raise ValueError('invalid field sizes')
    offset = HEADER.size
    fields = []
    for size in sizes:
        fields.append(plain[offset:offset + size])
        offset += size
    check_configuration(fields[0], fields[3], fields[4])
    return fields if fields[4] else fields[:3]


def recover(args):
    # One explicitly chosen offline workspace. A typo cannot route evidence to
    # another parent (e.g. the live state or config tree) or mount.
    workroot = args.archive.parent
    authority.private_dir(workroot)
    if (workroot.is_relative_to(authority.STATE_DIR) or workroot.is_relative_to(authority.RUNTIME_DIR)
            or any(os.path.lexists(workroot / name) for name in STATE)):
        raise Refusal('archive must be copied into an isolated offline workspace first')
    if args.command == 'recover' and args.output_dir.parent != workroot:
        raise Refusal('output must be a new directory beside the offline archive')
    fields = decrypt(args)
    # Validate with the actual release parser, in a fresh private, non-bootable directory.
    with tempfile.TemporaryDirectory(dir=args.archive.parent) as tmp:
        work = Path(tmp)
        for name, field in zip(NAMES, fields):
            with os.fdopen(authority.open_private(work / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL), 'wb') as f:
                f.write(field)
                f.flush()
                os.fsync(f.fileno())
        if not authority.load_owner(work / NAMES[1]):
            raise ValueError('missing owner')
        rows = _latest(work / NAMES[2])
        if args.command == 'recover':
            target = args.output_dir
            authority.private_dir(target.parent)
            target.mkdir(mode=0o700)  # never accept even an empty existing destination
            created = []
            try:
                for name in NAMES[:len(fields)]:
                    os.link(work / name, target / name)
                    created.append(target / name)
                authority.sync_dir(target)
                authority.sync_dir(target.parent)
            except BaseException:
                for entry in created:
                    entry.unlink()
                target.rmdir()
                raise
    return {'result': 'offline-evidence' if args.command == 'recover' else 'restore-checked',
            'unresolved': sum(r['state'] in {'pending', 'running', 'ambiguous'} for r in rows.values()),
            'activated': False}


def rollback(args):
    if not args.check_only:
        raise Refusal('automatic rollback unsupported: cannot establish external writer fencing, release compatibility or transfer provenance')
    if not re.fullmatch('[0-9a-f]{32}', args.expected_generation):
        raise Refusal('expected generation must be exactly 32 lowercase hexadecimal characters')
    with quiescent(args.state_dir):
        read_private(args.state_dir / 'owner.json', LIMITS[1])
        record = authority.load_owner(args.state_dir / 'owner.json')
        if not record or record['owner'] != 'legacy' or record['generation'] != args.expected_generation:
            raise Refusal('not the expected current legacy generation')
        read_private(args.state_dir / 'operations.jsonl', LIMITS[2])
        if any(r['state'] in {'running', 'pending', 'ambiguous', 'partial'} for r in _latest(args.state_dir / 'operations.jsonl').values()):
            raise Refusal('journal contains unresolved or partial operations')
    return {'result': 'local-generation-check-only', 'activated': False,
            'warning': 'not transfer evidence, writer fencing or authorization to start units'}


class Refusal(Exception):
    """Only static operator-safe messages; never echo input or exception details."""


def check_paths(args):
    for name, value in vars(args).items():
        if not isinstance(value, Path):
            continue
        path = value.absolute()
        if '..' in path.parts:
            raise Refusal('parent traversal is not accepted')
        for ancestor in reversed(path.parents):
            s = ancestor.lstat()
            if (not stat.S_ISDIR(s.st_mode) or s.st_uid not in {0, os.geteuid()} or
                    s.st_mode & 0o022 and not s.st_mode & stat.S_ISVTX):
                raise Refusal('path passes through an untrusted parent directory')
        setattr(args, name, path)
    if hasattr(args, 'key_file') and args.key_file.parent == args.archive.parent:
        raise Refusal('store the encryption key separately, outside the archive directory')
    if getattr(args, 'config_dir', None) and args.archive.is_relative_to(args.config_dir):
        raise Refusal('archive must be outside managed configuration')


def recovery_main(argv):
    parser = argparse.ArgumentParser(prog='unitrade', description=__doc__, allow_abbrev=False)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('backup', description='Offline backup under both existing authority locks. '
                       'Managed config, owner and journal only; no credentials, venue files, code, units or runtime state.', allow_abbrev=False)
    cfg = p.add_mutually_exclusive_group(required=True)
    cfg.add_argument('--config-dir', type=Path, help='private installer directory: build.json, frontends.json, installation.json')
    cfg.add_argument('--manifest', type=Path, help='private immutable build.json for unmanaged releases only')
    for flag, desc in (('state-dir', 'existing private backend state (0700)'),
                       ('key-file', '0600 file of 32 random bytes; keep separately'),
                       ('archive', 'new encrypted file in existing private directory')):
        p.add_argument('--'+flag, required=True, type=Path, help=desc)
    for cmd in ('recover', 'restore-check'):
        r = sub.add_parser(cmd, allow_abbrev=False, description='Authenticate and validate in private offline scratch. '
                           'No services, execution authority or live restore. Use an isolated, non-signing filesystem.')
        r.add_argument('--key-file', type=Path, required=True, help='0600 raw AES-256 key')
        r.add_argument('--archive', type=Path, required=True, help='encrypted backup in private writable scratch directory')
        if cmd == 'recover':
            r.add_argument('--output-dir', required=True, type=Path, help='new evidence directory beside the offline archive')
    r = sub.add_parser('rollback', allow_abbrev=False, description='Local preflight ONLY. Never apply a backup, '
                       'roll back code, transfer ownership or start legacy writers. Use independently verified transfer evidence.')
    r.add_argument('--state-dir', type=Path, required=True, help='current authoritative state; never a restored copy')
    r.add_argument('--expected-generation', required=True, help='exact generation from independently verified transfer receipt')
    r.add_argument('--check-only', action='store_true', help='verify local legacy generation and compatible, settled journal under both locks')
    args = parser.parse_args(argv)
    try:
        check_paths(args)
        action = {'backup': backup, 'restore-check': recover, 'recover': recover, 'rollback': rollback}[args.command]
        print(json.dumps(action(args)))
        return 0
    except Refusal as exc:
        print('refused: ' + str(exc), file=sys.stderr)
    except ImportError:
        print('refused: recovery dependency missing (requires cryptography)', file=sys.stderr)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, AttributeError):
        print('refused: unsafe, busy, missing, incompatible or invalid recovery input; nothing activated', file=sys.stderr)
    return 1


if __name__ == '__main__':
    # Read historical evidence formats without reinstating an installer or writer.
    # Custody migration/rollback and all service operations remain ./release only.
    if sys.argv[1:2] not in (['backup'], ['restore-check'], ['recover']):
        raise SystemExit('offline evidence backup/restore-check/recover only; use ./release for lifecycle')
    raise SystemExit(recovery_main(sys.argv[1:]))
