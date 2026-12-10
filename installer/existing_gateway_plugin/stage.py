#!/usr/bin/env python3
"""Discover registration ABI or generate an offline, revision-bound plugin bundle. Never activate."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
SOURCE = HERE/'unitrade_gateway'

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None: raise ValueError('cannot load local verifier')
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),module.__dict__)
    return module

contract = load('unitrade_registration_contract', SOURCE/'contract.py')
HOST_FILES, discover = contract.HOST_FILES, contract.discover

def stage(host, release, output):
    result = discover(host)
    if not result['supported']: raise ValueError('unsupported registration: '+result['status'])
    payload = load('unitrade_offline_payload', HERE.parent/'release_payload.py')
    payload.trusted(host); payload.trusted(output.parent)
    for rel in result['files']: payload.trusted(host/rel)
    if (not output.is_absolute() or os.path.lexists(output) or
            any(output.is_relative_to(p) for p in (host,release,HERE))):
        raise ValueError('expected an unused private staging destination outside input trees')
    payload.attest(release)
    seal = release/'seal.json'
    contract.product_origin(release,json.loads(seal.read_bytes()))
    source = release/'source'
    for f in ('__init__.py','contract.py','attach.py','runtime.py','plugin.yaml'):
        if (source/'installer/existing_gateway_plugin/unitrade_gateway'/f).read_bytes() != (SOURCE/f).read_bytes():
            raise ValueError('plugin differs from sealed product revision: '+f)
    lock = source/'installer/release-lock/gateway.json'
    if contract.digest(lock.read_bytes()) != '91e413531f71fb68e887323c10e406ed5f5f65ad8d4339067fb7e13b3f72872a':
        raise ValueError('unsupported product gateway lock')
    row = dict(schema=1,slug=contract.SLUG,host=str(host),host_files=result['files'],
               release=str(release),revision=release.name,seal_sha256=contract.digest(seal.read_bytes()))
    output.mkdir(mode=0o700)
    try:
        dst=output/contract.SLUG; dst.mkdir(mode=0o700)
        for f in ('__init__.py','contract.py','attach.py','runtime.py','plugin.yaml'):
            shutil.copyfile(SOURCE/f,dst/f); (dst/f).chmod(0o400)
        # importlib treats a regular file here as an unwritable cache directory, even for root.
        (dst/'__pycache__').touch(mode=0o400)
        record=dst/'host-binding.json'; record.write_text(json.dumps(row,sort_keys=True)+'\n'); record.chmod(0o400)
        dst.chmod(0o500)
        return dict(plugin=str(dst),binding_sha256=contract.digest(record.read_bytes()),activated=False)
    except BaseException:
        shutil.rmtree(output); raise

def main():
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('discover','stage'):
        s=sub.add_parser(cmd); s.add_argument('--host',type=Path,required=True)
        if cmd=='stage':
            s.add_argument('--release',type=Path,required=True); s.add_argument('--output',type=Path,required=True)
    a=p.parse_args(); result=discover(a.host) if a.cmd=='discover' else stage(a.host,a.release,a.output)
    print(json.dumps(result,sort_keys=True)); return 2 if result.get('supported') is False else 0

if __name__=='__main__': raise SystemExit(main())
