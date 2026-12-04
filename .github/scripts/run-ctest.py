import json
import subprocess
import sys


def main(ctest, build_dir, *required):
    command = [ctest, "--test-dir", build_dir]
    listing = subprocess.check_output([*command, "--show-only=json-v1"])
    present = {test["name"] for test in json.loads(listing)["tests"]}
    missing = set(required) - present
    if missing:
        raise SystemExit("Missing required CTest tests: " + ", ".join(sorted(missing)))
    return subprocess.call([*command, "--output-on-failure", "--no-tests=error"])


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
