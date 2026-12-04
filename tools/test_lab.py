#!/usr/bin/env python3
"""Require the real bundled vulnerable/patched accounting comparison to pass."""

import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def probe_service(service):
    command = ["docker", "compose", "-f", "env/compose.yaml", "run", "--rm",
               "--no-deps", "probe", "--verbose", "--insecure", f"https://{service}"]
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True,
                            timeout=240, check=False)
    if result.stderr:
        print(result.stderr, file=sys.stderr, end="")
    try:
        verdict = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"{service} did not produce one JSON result: {result.stdout!r}") from error
    print(json.dumps({"service": service, "exit": result.returncode, **verdict}, sort_keys=True))
    return result.returncode, verdict


def main():
    try:
        positive_exit, positive = probe_service("vulnerable")
        negative_exit, negative = probe_service("patched")
        passed = (positive_exit == 0
                  and positive.get("result") == "accounting-overcredit-confirmed"
                  and positive.get("ping_ack") is True
                  and negative_exit == 1 and negative.get("result") == "not-confirmed")
        if not passed:
            raise RuntimeError("the complete positive and negative controls were not both observed")
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"Live comparison failed: {error}", file=sys.stderr)
        return 1
    print("Live vulnerable/patched comparison passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
