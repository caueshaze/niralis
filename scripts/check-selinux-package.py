#!/usr/bin/env python3
"""Check file contexts in a compiled Niralis SELinux module, without installing it."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

REQUIRED = {
    r"/run/niralis-admission(/.*)?": "niralis_var_run_t",
    r"/run/niralis(/.*)?": "niralis_var_run_t",
    r"/var/lib/niralis(/.*)?": "niralis_var_lib_t",
}


def check(package: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="niralis-policy-check-") as directory:
        module = Path(directory) / "niralis.mod"
        contexts = Path(directory) / "niralis.fc"
        subprocess.run(
            ["semodule_unpackage", str(package), str(module), str(contexts)],
            check=True, capture_output=True, text=True,
        )
        entries = {}
        for line in contexts.read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2:
                entries[parts[0]] = parts[-1]
        for pattern, label in REQUIRED.items():
            expected = f"system_u:object_r:{label}:s0"
            if entries.get(pattern) != expected:
                raise ValueError(f"{pattern}: expected {expected}, got {entries.get(pattern)!r}")
            print(f"{pattern} {expected}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    args = parser.parse_args()
    try:
        check(args.package)
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(f"invalid SELinux package: {error}", file=sys.stderr)
        sys.exit(1)
