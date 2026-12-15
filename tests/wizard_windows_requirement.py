"""Verify exact installer-owned Windows requirement and similar negative dialogs."""
import argparse
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--wine', required=True)
    p.add_argument('--probe', required=True)
    p.add_argument('--fixtures', required=True)
    a = p.parse_args()
    for index in range(4):
        fixture = a.fixtures + '\\requirement' + str(index) + '.exe'
        result = subprocess.run([a.wine, a.probe, '--drive-wizard-with-license', fixture],
                                capture_output=True, text=True, timeout=30)
        marker = 'exeharbor wizard prerequisite=windows10-x64' in result.stdout
        assert result.returncode == (67 if index == 0 else 9) and marker == (index == 0), (index, result.returncode, result.stdout, result.stderr)
        print('case', index, 'exit', result.returncode, 'marker', marker, flush=True)


if __name__ == '__main__':
    main()
