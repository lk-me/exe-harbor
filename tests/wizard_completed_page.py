"""Exercise completion-page automation in an isolated Wine display and prefix."""
import argparse
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--wine', required=True)
    p.add_argument('--probe', required=True)
    p.add_argument('--fixtures', required=True, help='Windows directory containing fixture0.exe to fixture3.exe')
    a = p.parse_args()
    for index in range(4):
        fixture = a.fixtures + '\\fixture' + str(index) + '.exe'
        result = subprocess.run([a.wine, a.probe, '--drive-wizard-with-license', fixture],
                                capture_output=True, text=True, timeout=30)
        clicked = 'wizard action=close_completed' in result.stdout
        if index == 0:
            assert result.returncode == 0 and clicked, (index, result.returncode, result.stdout, result.stderr)
        else:
            assert result.returncode != 0 and not clicked, (index, result.returncode, result.stdout, result.stderr)
        print('case', index, 'exit', result.returncode, 'clicked', clicked, flush=True)


if __name__ == '__main__':
    main()
