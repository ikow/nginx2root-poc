#!/usr/bin/env python3
"""Read-only nginx/SCTP version inventory and optional TLS ALPN probe."""

import argparse
import json
import platform
import re
import shutil
import socket
import ssl
import subprocess
from urllib.parse import urlsplit


VERSION = re.compile(r"(?<!\d)(\d+)\.(\d+)(?:\.(\d+))?")
KERNEL_FIRST_FIXED = {
    (5, 10): 265, (5, 15): 216, (6, 1): 183, (6, 6): 148,
    (6, 12): 101, (6, 18): 42, (7, 1): 6,
}
BACKPORT_CAVEAT = "Vendor backports and build configuration are not evaluated."


def parse_version(value):
    match = VERSION.search(value)
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


def classify_nginx(value):
    version = parse_version(value)
    if version is None:
        assessment = "unknown"
    elif version < (1, 9, 5):
        assessment = "outside-upstream-affected-range"
    elif version >= (1, 31, 9) or version[:2] == (1, 30) and version[2] >= 7:
        assessment = "upstream-fixed-range"
    else:
        assessment = "upstream-affected-range"
    return {"cve": "CVE-2026-123007", "version": value,
            "assessment": assessment, "caveat": BACKPORT_CAVEAT}


def classify_kernel(value):
    version = parse_version(value)
    if version is None:
        assessment = "unknown"
    elif re.search(r"(?:-|\.)rc\d+", value):
        assessment = "unknown-prerelease"
    elif version < (2, 6, 25):
        assessment = "outside-upstream-affected-range"
    elif (version >= (7, 2, 0)
          or version[:2] in KERNEL_FIRST_FIXED
          and version[2] >= KERNEL_FIRST_FIXED[version[:2]]):
        assessment = "upstream-fixed-range"
    else:
        assessment = "upstream-affected-range"
    return {"cve": "CVE-2026-64564", "release": value,
            "assessment": assessment, "caveat": BACKPORT_CAVEAT}


def probe_alpn(value, insecure=False):
    target = urlsplit(value)
    if (target.scheme != "https" or not target.hostname
            or target.username is not None or target.password is not None
            or target.path not in ("", "/") or target.query or target.fragment):
        raise ValueError("--target must be one HTTPS origin")
    port = 443 if target.port is None else target.port
    if not 1 <= port <= 65535:
        raise ValueError("invalid port")
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(["h2", "http/1.1"])
    with socket.create_connection((target.hostname, port), timeout=5) as connection:
        with context.wrap_socket(connection, server_hostname=target.hostname) as tls:
            selected = tls.selected_alpn_protocol()
            return {"target": value, "alpn": selected, "tls": tls.version(),
                    "http2_negotiated": selected == "h2",
                    "assessment": "transport-inventory-not-a-vulnerability-test"}


def local_nginx_version():
    executable = shutil.which("nginx")
    if executable is None:
        return None
    result = subprocess.run([executable, "-v"], capture_output=True,
                            text=True, timeout=5, check=False)
    return (result.stdout + result.stderr).strip() if result.returncode == 0 else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", action="store_true")
    parser.add_argument("--nginx-version")
    parser.add_argument("--kernel-release")
    parser.add_argument("--target", help="one explicitly selected HTTPS origin")
    parser.add_argument("--insecure", action="store_true")
    arguments = parser.parse_args(argv)
    if not any((arguments.local, arguments.nginx_version,
                arguments.kernel_release, arguments.target)):
        parser.error("provide --local, --nginx-version, --kernel-release, or --target")
    result = {"schema": 1, "mode": "read-only-inventory"}
    nginx_version = arguments.nginx_version
    kernel_release = arguments.kernel_release
    if arguments.local:
        nginx_version = nginx_version or local_nginx_version()
        result["operating_system"] = platform.system()
        if result["operating_system"] == "Linux":
            kernel_release = kernel_release or platform.release()
        elif kernel_release is None:
            result["kernel"] = {"cve": "CVE-2026-64564",
                                "release": platform.release(),
                                "assessment": "not-linux"}
    if nginx_version:
        result["nginx"] = classify_nginx(nginx_version)
    if kernel_release:
        result["kernel"] = classify_kernel(kernel_release)
    try:
        if arguments.target:
            result["transport"] = probe_alpn(arguments.target, arguments.insecure)
    except (OSError, ValueError) as error:
        result["error"] = str(error)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
