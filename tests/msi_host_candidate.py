"""Integration check for untrusted MSI host declarations; run in an isolated Wine prefix."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=120).stdout


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('sample', 'wine', 'wineboot', 'probe', 'host', 'minimum', 'target'):
        p.add_argument('--' + name, required=True)
    args = p.parse_args()
    original = Path(args.sample)
    digest = hashlib.sha256(original.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix='msi-host-declaration-') as tmp:
        root = Path(tmp)
        os.environ.update(WINEPREFIX=str(root / 'prefix'), WINEARCH='win64', WINEDEBUG='-all',
                          WINEDLLOVERRIDES='winemenubuilder.exe=;mscoree,mshtml=')
        run([args.wineboot, '--init'])
        copies = {}
        for case in ('original', 'missing', 'unsafe'):
            copy = root / (case + '.msi')
            shutil.copyfile(original, copy)
            copies[case] = copy
        run(['msibuild', str(copies['missing']), '-q', "DELETE FROM `Property` WHERE `Property` = 'HostName'"])
        run(['msibuild', str(copies['unsafe']), '-q', "UPDATE `Property` SET `Value` = '..\\bad.exe' WHERE `Property` = 'TARGETEXE'"])
        results = {}
        for case, path in copies.items():
            winpath = 'Z:' + str(path).replace('/', '\\')
            results[case] = json.loads(run([args.wine, args.probe, '--msi-summary', winpath]))
        keys = ('msi_declared_host_candidate', 'msi_declared_host_minimum', 'msi_declared_host_executable')
        assert [results['original'].get(k) for k in keys] == [args.host, args.minimum, args.target], results
        assert all(k not in results[case] for k in keys for case in ('missing', 'unsafe')), results
        assert hashlib.sha256(original.read_bytes()).hexdigest() == digest
        subprocess.run([str(Path(args.wine).with_name('wineserver')), '-k'], check=False, capture_output=True)
        print(json.dumps({'positive': results['original'], 'missing': results['missing'], 'unsafe': results['unsafe']}))


if __name__ == '__main__':
    main()
