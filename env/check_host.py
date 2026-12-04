#!/usr/bin/env python3
"""Inventory local kernel prerequisites without loading or enabling SCTP."""

import argparse
import gzip
import json
import os
from pathlib import Path
import platform
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scanner.scan import classify_kernel


REFERENCE_KERNEL = "6.12.95+deb13-amd64"


def read_text(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, UnicodeError):
        return None


def config_value(release, name):
    configuration = read_text(f"/boot/config-{release}")
    if configuration is None:
        try:
            with gzip.open("/proc/config.gz", "rt") as source:
                configuration = source.read()
        except OSError:
            return "unknown"
    for line in configuration.splitlines():
        if line.startswith(name + "="):
            return line.split("=", 1)[1]
        if line == "# " + name + " is not set":
            return "n"
    return "unknown"


def namespace_ids():
    result = {}
    for namespace in ("user", "mnt", "pid", "net"):
        try:
            result[namespace] = {
                "self": os.readlink(f"/proc/self/ns/{namespace}"),
                "pid1": os.readlink(f"/proc/1/ns/{namespace}"),
            }
        except OSError:
            result[namespace] = None
    return result


def inventory():
    release = platform.release()
    operating_system = platform.system()
    status = read_text("/proc/self/status") or ""
    fields = {}
    for line in status.splitlines():
        name, separator, value = line.partition(":")
        if separator and name in {"Uid", "Gid", "CapEff", "Seccomp", "NoNewPrivs"}:
            fields[name] = value.strip()
    return {
        "schema": 1, "operating_system": operating_system,
        "kernel": (classify_kernel(release) if operating_system == "Linux" else
                   {"cve": "CVE-2026-64564", "release": release,
                    "assessment": "not-linux"}),
        "matches_full_chain_reference": (operating_system == "Linux"
                                         and release == REFERENCE_KERNEL),
        "sctp_kernel_config": config_value(release, "CONFIG_IP_SCTP"),
        "sctp_sys_module_present": Path("/sys/module/sctp").exists(),
        "unprivileged_userns_clone": read_text("/proc/sys/kernel/unprivileged_userns_clone"),
        "max_user_namespaces": read_text("/proc/sys/user/max_user_namespaces"),
        "panic_on_warn": read_text("/proc/sys/kernel/panic_on_warn"),
        "process": fields, "namespaces": namespace_ids(),
        "note": "No sockets, namespaces, modules, sysctls, or boot settings were changed.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-reference-kernel", action="store_true")
    arguments = parser.parse_args(argv)
    result = inventory()
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(arguments.require_reference_kernel
               and not result["matches_full_chain_reference"])


if __name__ == "__main__":
    raise SystemExit(main())
