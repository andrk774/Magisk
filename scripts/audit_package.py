#!/usr/bin/env python3
"""Bounded, read-only inventory of a locally built full APK (no extraction).

Checks ZIP integrity and required packaging entries, not signatures, Android
manifest semantics, installation, or source-to-binary reproducibility.
"""
import argparse
import hashlib
import json
import stat
import zipfile
from pathlib import Path, PurePosixPath

MAX_BYTES = 512 * 1024 * 1024
REQUIRED = {'AndroidManifest.xml', 'resources.arsc', 'classes.dex'}


def inventory(path, required_abis=()):
    path = Path(path)
    if path.stat().st_size > MAX_BYTES:
        raise ValueError('APK exceeds 512 MiB audit limit')
    entries = []
    with zipfile.ZipFile(path) as archive:
        infos = archive.infolist()
        if len(infos) > 50000 or sum(i.file_size for i in infos) > MAX_BYTES:
            raise ValueError('Expanded APK exceeds audit limits')
        names = set()
        for item in infos:
            name = item.filename
            if name in names:
                raise ValueError('Duplicate ZIP entry: ' + name)
            names.add(name)
            if item.orig_filename != name or not name or '\\' in name or name.startswith('/') or ':' in name or '..' in name.split('/') or stat.S_ISLNK(item.external_attr >> 16):
                raise ValueError('Unsafe ZIP entry: ' + name)
            if item.is_dir():
                continue
            digest = hashlib.sha256()
            with archive.open(item) as stream:
                while chunk := stream.read(64 * 1024):
                    digest.update(chunk)  # Reading to EOF also verifies ZIP CRC.
            entries.append({'name': name, 'bytes': item.file_size, 'sha256': digest.hexdigest()})
        files = {entry['name']: entry for entry in entries}
        if not REQUIRED <= files.keys() or any(files[name]['bytes'] == 0 for name in REQUIRED & files.keys()):
            raise ValueError('Full APK must contain nonempty Manifest, resources.arsc and classes.dex')
    native = [item['name'] for item in entries if len(PurePosixPath(item['name']).parts) == 3 and item['name'].startswith('lib/') and item['name'].endswith('.so')]
    abis = sorted({PurePosixPath(name).parts[1] for name in native})
    missing = set(required_abis) - set(abis)
    if missing:
        raise ValueError('Missing required ABI: ' + ', '.join(sorted(missing)))
    with path.open('rb') as stream:
        file_hash = hashlib.sha256()
        while chunk := stream.read(64 * 1024):
            file_hash.update(chunk)
        digest = file_hash.hexdigest()
    return {'schema': 1, 'file': path.name, 'bytes': path.stat().st_size,
            'sha256': digest, 'abis': abis, 'native': sorted(native),
            'entries': sorted(entries, key=lambda x: x['name']),
            'signatureChecked': False, 'sourceMatchChecked': False}


def compare(current, baseline):
    if baseline.get('schema') != 1:
        raise ValueError('Unsupported baseline schema')
    old = {entry['name']: entry['sha256'] for entry in baseline['entries']}
    new = {entry['name']: entry['sha256'] for entry in current['entries']}
    return {'added': sorted(new.keys() - old.keys()),
            'removed': sorted(old.keys() - new.keys()),
            'changed': sorted(k for k in old.keys() & new.keys() if old[k] != new[k])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('apk', type=Path)
    parser.add_argument('--require-abi', action='append', default=[])
    parser.add_argument('--baseline', type=Path, help='Previous JSON inventory')
    args = parser.parse_args()
    try:
        report = inventory(args.apk, args.require_abi)
        if args.baseline:
            if args.baseline.stat().st_size > 32 * 1024 * 1024:
                raise ValueError('Baseline exceeds 32 MiB')
            report['comparison'] = compare(report, json.loads(args.baseline.read_text(encoding='utf-8-sig')))
    except (OSError, ValueError, KeyError, TypeError, zipfile.BadZipFile, RuntimeError) as error:
        parser.exit(1, 'Package audit failed: ' + str(error) + '\n')
    print(json.dumps(report, ensure_ascii=True, indent=2))


if __name__ == '__main__':
    main()
