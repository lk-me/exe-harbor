"""Verify installer-user selection and refusal of ambiguous scope controls."""
import argparse
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wine", required=True)
    parser.add_argument("--probe", required=True)
    parser.add_argument("--fixtures", required=True)
    args = parser.parse_args()
    for index in range(8):
        fixture = args.fixtures + f"\\scope{index}.exe"
        result = subprocess.run([args.wine, args.probe, "--drive-wizard-with-license", fixture],
                                capture_output=True, text=True, timeout=30)
        clicked = "wizard action=install" in result.stdout
        # The fixture itself exits with 9 after waiting for a click. A launch
        # failure must not look like a successful refusal to click.
        expected = (0, True) if index == 0 else (9, False)
        assert (result.returncode, clicked) == expected, (index, result)
        print("case", index, "exit", result.returncode, "clicked", clicked, flush=True)


if __name__ == "__main__":
    main()
