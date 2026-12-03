#!/usr/bin/env python3
"""Assembles a Unified Kernel Image (.efi) from systemd-boot's EFI stub."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys

MAX_UKI_BYTES = 1073741824


def align_4k(val: int) -> int:
    return (val + 4095) & ~4095


def next_section_vma(stub_path: str) -> int:
    out = subprocess.check_output(["objdump", "-h", stub_path], text=True)
    max_end = 0
    for line in out.splitlines():
        match = re.match(
            r"^\s*\d+\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+",
            line,
        )
        if match:
            size = int(match.group(1), 16)
            vma = int(match.group(2), 16)
            max_end = max(max_end, vma + size)
    if max_end == 0:
        raise ValueError(f"could not parse sections in EFI stub: {stub_path}")
    return align_4k(max_end)


def main() -> int:
    parser = argparse.ArgumentParser(description="Assemble a systemd Unified Kernel Image.")
    parser.add_argument("--stub", default="/usr/lib/systemd/boot/efi/linuxx64.efi.stub")
    parser.add_argument("--os-release", required=True)
    parser.add_argument("--cmdline", required=True)
    parser.add_argument("--uname", required=True)
    parser.add_argument("--linux", required=True)
    parser.add_argument("--initrd", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    sections = [
        (".osrel", args.os_release),
        (".cmdline", args.cmdline),
        (".uname", args.uname),
        (".linux", args.linux),
        (".initrd", args.initrd),
    ]

    vma = next_section_vma(args.stub)
    cmd = ["objcopy"]
    for name, path in sections:
        size = os.path.getsize(path)
        cmd.extend(
            [
                "--add-section",
                f"{name}={path}",
                "--change-section-vma",
                f"{name}=0x{vma:x}",
            ]
        )
        vma = align_4k(vma + size)

    cmd.extend([args.stub, args.output])
    subprocess.run(cmd, check=True)

    uki_size = os.path.getsize(args.output)
    if uki_size > MAX_UKI_BYTES:
        print(
            f"ERROR: UKI size {uki_size} exceeds 1 GB limit ({MAX_UKI_BYTES})",
            file=sys.stderr,
        )
        return 1

    with open(args.output, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()

    print(f"Assembled {args.output} ({uki_size} bytes, sha256={digest})")
    subprocess.run(["objdump", "-h", args.output], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
