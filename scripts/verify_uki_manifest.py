#!/usr/bin/env python3
"""Verifies that a generated UKI manifest satisfies the sealed UKI policy."""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import sys

FORBIDDEN_PACKAGES = (
    "openssh-server",
    "sudo",
    "cloud-init",
    "netplan.io",
    "python3",
    "python3-yaml",
    "curl",
    "jq",
)

REQUIRED_CMDLINE_FLAGS = (
    "lockdown=confidentiality",
    "module.sig_enforce=1",
    "systemd.debug_shell=0",
    "systemd.import_credentials=no",
    "systemd.gpt_auto=0",
    "efi=noruntime",
    "random.trust_bootloader=off",
    "random.trust_cpu=on",
)


def require(cond: bool, msg: object) -> None:
    """Fail closed regardless of Python -O optimization flags."""
    if not cond:
        raise RuntimeError(str(msg))


def verify_cmdline_tokens(cmdline: str, label: str) -> None:
    """Require exact ASCII space-delimited tokens and reject kernel/systemd override bypasses."""
    require(
        isinstance(cmdline, str) and bool(cmdline) and all(0x20 <= ord(c) <= 0x7E for c in cmdline),
        f"{label} must be non-empty printable ASCII",
    )
    # Linux kernel next_arg() strips quotes around tokens and stops kernel parameter
    # parsing at standalone `--`; forbid quotes and `--` outright in measured UKI cmdlines.
    require(
        '"' not in cmdline and "'" not in cmdline,
        f"{label} must not contain quote characters",
    )
    tokens = [t for t in cmdline.split(" ") if t]
    require("--" not in tokens, f"{label} must not contain kernel arg terminator '--'")

    forbidden_bare = {"single", "emergency", "rescue", "s", "S", "1", "-b"}
    # Strict allowlist of systemd.* cmdline keys permitted in a sealed UKI.
    # Rejects every other systemd.* / rd.systemd.* knob (setenv, unit, crash_shell,
    # confirm_spawn, set_credential*, dump_core, mask, wants, run*, volatile, etc.).
    allowed_systemd_tokens = {
        "systemd.debug_shell": "0",
        "systemd.import_credentials": "no",
        "systemd.gpt_auto": "0",
    }
    for tok in tokens:
        require(tok not in forbidden_bare, f"{label} contains forbidden boot mode token {tok!r}")
        raw_key, has_eq, raw_val = tok.partition("=")
        norm_key = raw_key.replace("-", "_")
        norm_no_rd = norm_key[3:] if norm_key.startswith("rd.") else norm_key
        require(
            norm_key != "init" and (norm_key != "rdinit" or raw_val == "/init"),
            f"{label} contains forbidden init override {tok!r}",
        )
        if norm_no_rd.startswith("systemd."):
            expected_val = allowed_systemd_tokens.get(norm_no_rd)
            require(
                expected_val is not None and has_eq and raw_val == expected_val,
                f"{label} contains disallowed systemd override {tok!r}",
            )

    for flag in REQUIRED_CMDLINE_FLAGS:
        require(flag in tokens, f"{label} missing required token {flag!r}")
        if "=" in flag:
            req_key, req_val = flag.split("=", 1)
            norm_req_key = req_key.replace("-", "_")
            for tok in tokens:
                raw_key, has_eq, raw_val = tok.partition("=")
                norm_tok_key = raw_key.replace("-", "_")
                norm_tok_no_rd = norm_tok_key[3:] if norm_tok_key.startswith("rd.") else norm_tok_key
                if norm_tok_key == norm_req_key or (
                    norm_req_key.startswith("systemd.") and norm_tok_no_rd == norm_req_key
                ):
                    require(
                        has_eq and raw_val == req_val,
                        f"{label} contains conflicting override token {tok!r} for {flag!r}",
                    )


def extract_pe_section_bytes(data: bytes, target_name: bytes) -> bytes | None:
    """Parse PE/COFF section headers from UKI .efi bytes and return unique raw section bytes."""
    require(len(data) >= 0x40 and data[:2] == b"MZ", "UKI .efi missing PE/COFF MZ header")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    require(
        pe_off + 24 <= len(data) and data[pe_off : pe_off + 4] == b"PE\x00\x00",
        "UKI .efi missing PE signature",
    )
    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_hdr_size
    found: bytes | None = None
    for idx in range(num_sections):
        entry_off = sec_off + idx * 40
        require(entry_off + 40 <= len(data), "UKI .efi PE section header table truncated")
        raw_name = data[entry_off : entry_off + 8].rstrip(b"\x00")
        virt_size, _virt_addr, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, entry_off + 8
        )
        if raw_name == target_name:
            require(found is None, f"UKI .efi contains duplicate PE section {target_name!r}")
            require(
                virt_size > 0 and raw_size > 0,
                f"UKI .efi section {target_name!r} must have non-zero VirtualSize and SizeOfRawData",
            )
            end = raw_ptr + min(virt_size, raw_size)
            require(end <= len(data), f"UKI .efi section {target_name!r} truncated")
            found = data[raw_ptr:end]
    return found


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <manifest.json>", file=sys.stderr)
        return 2

    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        manifest = json.load(fh)

    require(isinstance(manifest, dict), "manifest JSON root must be an object")
    profile = manifest.get("profile")
    require(
        profile in ("mx", "maid", "edge", "node"),
        f"manifest profile must be one of mx/maid/edge/node, got {profile!r}",
    )

    require(manifest.get("sealed") is True, manifest)
    require(manifest.get("no_ssh") is True, manifest)
    require(manifest.get("no_pull_agent") is True, manifest)
    require(manifest.get("no_cloud_init") is True, manifest)
    require(manifest.get("no_python") is True, manifest)
    require(manifest.get("no_curl") is True, manifest)
    require(manifest.get("no_jq") is True, manifest)
    require(manifest.get("attested_ram_bootstrap") is True, manifest)
    require(manifest.get("sev_snp_sealed_secrets") is True, manifest)
    require(manifest.get("require_sev_snp") is True, manifest)
    require(manifest.get("raw_vault_supported") is True, manifest)
    require(isinstance(manifest.get("forbid_ext4_data"), bool), manifest)
    require(manifest.get("nts_time_sync") is True, manifest)
    require(manifest.get("no_unmeasured_credentials") is True, manifest)
    require(manifest.get("no_gpt_auto") is True, manifest)
    if manifest.get("profile") == "node" or os.environ.get("UKI_VERIFY_ALLOW_EXT4") != "1":
        require(
            manifest.get("forbid_ext4_data") is True,
            f"forbid_ext4_data must be true for profile {manifest.get('profile')!r}",
        )
    if os.environ.get("UKI_VERIFY_REQUIRE_SIGNED_BOOTSTRAP") == "1":
        require(
            manifest.get("signed_bootstrap_enforced") is True,
            "signed_bootstrap_enforced must be true",
        )
        bp_sha = manifest.get("bootstrap_pubkey_sha256")
        require(
            isinstance(bp_sha, str) and bool(re.fullmatch(r"[0-9a-f]{64}", bp_sha)),
            f"invalid bootstrap_pubkey_sha256: {bp_sha!r}",
        )
    elif manifest.get("signed_bootstrap_enforced") is True:
        bp_sha = manifest.get("bootstrap_pubkey_sha256")
        require(
            isinstance(bp_sha, str) and bool(re.fullmatch(r"[0-9a-f]{64}", bp_sha)),
            f"invalid bootstrap_pubkey_sha256: {bp_sha!r}",
        )
    require(manifest.get("lockdown") == "confidentiality", manifest)
    cmdline = manifest.get("cmdline", "")
    verify_cmdline_tokens(cmdline, "manifest cmdline")

    require_snaps = os.environ.get("UKI_VERIFY_ALLOW_UNPINNED_SNAPSHOT") != "1"
    for snap_key in ("debian_snapshot", "builder_debian_snapshot"):
        snap_val = manifest.get(snap_key)
        if snap_val is None:
            require(not require_snaps, f"missing required pinned {snap_key}")
        else:
            require(
                isinstance(snap_val, str) and bool(re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", snap_val)),
                f"invalid {snap_key}: {snap_val!r}",
            )

    raw_pkgs = manifest.get("packages")
    require(
        isinstance(raw_pkgs, list) and all(isinstance(p, str) for p in raw_pkgs),
        "manifest packages must be a list of strings",
    )
    pkgs = set(raw_pkgs)
    require(bool(pkgs), "manifest packages list must not be empty")
    for forbidden in FORBIDDEN_PACKAGES:
        matches = [p for p in pkgs if p == forbidden or p.startswith(forbidden + "=")]
        require(not matches, f"forbidden package present in UKI rootfs: {matches}")

    binaries = manifest.get("binaries")
    require(isinstance(binaries, dict) and bool(binaries), "manifest binaries must be a non-empty object")
    for bin_path, bin_digest in binaries.items():
        require(
            isinstance(bin_path, str)
            and isinstance(bin_digest, str)
            and bool(re.fullmatch(r"[0-9a-f]{64}", bin_digest)),
            f"invalid measured binary digest entry: {bin_path!r} -> {bin_digest!r}",
        )
    require("/usr/local/bin/maid-node" in binaries, "missing measured maid-node binary hash")
    require("/usr/local/bin/uki-seal" in binaries, "missing measured uki-seal binary hash")
    require(
        "/usr/local/sbin/elektrine-uki-mount-data" in binaries,
        "missing measured elektrine-uki-mount-data script hash",
    )
    if manifest.get("profile") in ("mx", "edge", "node"):
        require(
            "/usr/local/sbin/elektrine-seal-kt-witness-state" in binaries,
            "missing measured elektrine-seal-kt-witness-state script hash",
        )
    if manifest.get("profile") == "mx":
        for required in (
            "/usr/local/bin/mta-inbound",
            "/usr/local/bin/mta-outbound",
            "/usr/local/bin/monarch",
            "/usr/local/bin/kt-witness",
        ):
            require(required in binaries, f"missing measured binary hash: {required}")
    elif manifest.get("profile") == "edge":
        for required in (
            "/usr/local/bin/elektrine-edge",
            "/usr/local/bin/monarch",
            "/usr/local/bin/kt-witness",
            "/usr/bin/caddy",
        ):
            require(required in binaries, f"missing measured binary hash: {required}")
    elif manifest.get("profile") == "node":
        for required in (
            "/usr/local/bin/elektrine-edge",
            "/usr/local/bin/elektrine-dns-mirror",
            "/usr/local/bin/elektrine-node-apps",
            "/usr/local/bin/elektrined",
            "/usr/local/bin/mta-inbound",
            "/usr/local/bin/mta-outbound",
            "/usr/local/bin/monarch",
            "/usr/local/bin/kt-witness",
            "/usr/bin/caddy",
            "/usr/local/sbin/elektrine-node-bootstrap",
        ):
            require(required in binaries, f"missing measured binary hash: {required}")

    # Independently verify the sibling .efi artifact on disk so manifest checks
    # are cryptographically bound to the actual PE binary rather than JSON alone.
    manifest_path = os.path.abspath(sys.argv[1])
    require(
        manifest_path.endswith(".manifest.json"),
        f"manifest path must end with .manifest.json: {manifest_path}",
    )
    efi_path = manifest_path.removesuffix(".manifest.json") + ".efi"
    if os.environ.get("UKI_VERIFY_ALLOW_MISSING_EFI") != "1":
        require(os.path.isfile(efi_path), f"missing required sibling UKI .efi: {efi_path}")
    if os.path.isfile(efi_path):
        # Single atomic read eliminates TOCTOU between SHA-256 verification and PE .cmdline parsing.
        with open(efi_path, "rb") as ef:
            efi_bytes = ef.read()
        actual_size = len(efi_bytes)
        require(
            actual_size == manifest.get("size_bytes"),
            f".efi size mismatch: actual={actual_size} manifest={manifest.get('size_bytes')}",
        )
        require(efi_bytes[:2] == b"MZ", "UKI .efi missing PE/COFF MZ header")
        actual_sha = hashlib.sha256(efi_bytes).hexdigest()
        require(
            actual_sha == manifest.get("sha256"),
            f".efi sha256 mismatch: actual={actual_sha} manifest={manifest.get('sha256')}",
        )
        pe_cmdline_bytes = extract_pe_section_bytes(efi_bytes, b".cmdline")
        require(pe_cmdline_bytes is not None, "UKI .efi missing required .cmdline PE section")
        trimmed_pe = pe_cmdline_bytes.rstrip(b"\x00")
        require(b"\x00" not in trimmed_pe, "UKI .efi .cmdline contains embedded NUL byte")
        pe_cmdline = trimmed_pe.decode("ascii", errors="strict").strip(" ")
        require(
            pe_cmdline == cmdline.strip(" "),
            f".efi PE .cmdline section mismatch: pe={pe_cmdline!r} manifest={cmdline.strip(' ')!r}",
        )
        verify_cmdline_tokens(pe_cmdline, ".efi PE .cmdline")

    print(
        f"Verified sealed UKI manifest ({manifest.get('profile')}: "
        f"{len(pkgs)} packages, {len(binaries)} measured binaries)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
