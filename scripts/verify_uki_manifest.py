#!/usr/bin/env python3
"""Verifies that a generated UKI manifest satisfies the sealed UKI policy."""

import json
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


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <manifest.json>", file=sys.stderr)
        return 2

    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        manifest = json.load(fh)

    assert manifest.get("sealed") is True, manifest
    assert manifest.get("no_ssh") is True, manifest
    assert manifest.get("no_pull_agent") is True, manifest
    assert manifest.get("no_cloud_init") is True, manifest
    assert manifest.get("no_python") is True, manifest
    assert manifest.get("no_curl") is True, manifest
    assert manifest.get("no_jq") is True, manifest
    assert manifest.get("attested_ram_bootstrap") is True, manifest
    assert manifest.get("sev_snp_sealed_secrets") is True, manifest
    assert manifest.get("require_sev_snp") is True, manifest
    assert manifest.get("raw_vault_supported") is True, manifest
    assert isinstance(manifest.get("forbid_ext4_data"), bool), manifest
    assert manifest.get("nts_time_sync") is True, manifest
    assert manifest.get("no_unmeasured_credentials") is True, manifest
    assert manifest.get("no_gpt_auto") is True, manifest
    if manifest.get("profile") == "node":
        assert manifest.get("forbid_ext4_data") is True, manifest
    assert manifest.get("lockdown") == "confidentiality", manifest
    cmdline = manifest.get("cmdline", "")
    assert "lockdown=confidentiality" in cmdline, manifest
    assert "module.sig_enforce=1" in cmdline, manifest
    assert "systemd.debug_shell=0" in cmdline, manifest
    assert "systemd.import_credentials=no" in cmdline, manifest
    assert "systemd.gpt_auto=0" in cmdline, manifest
    assert "efi=noruntime" in cmdline, manifest
    assert "random.trust_bootloader=off" in cmdline, manifest
    assert "random.trust_cpu=on" in cmdline, manifest

    import re

    for snap_key in ("debian_snapshot", "builder_debian_snapshot"):
        snap_val = manifest.get(snap_key)
        if snap_val is not None:
            assert isinstance(snap_val, str) and re.fullmatch(
                r"[0-9]{8}T[0-9]{6}Z", snap_val
            ), f"invalid {snap_key}: {snap_val!r}"

    pkgs = set(manifest.get("packages", []))
    assert pkgs, "manifest packages list must not be empty"
    for forbidden in FORBIDDEN_PACKAGES:
        matches = [p for p in pkgs if p == forbidden or p.startswith(forbidden + "=")]
        assert not matches, f"forbidden package present in UKI rootfs: {matches}"

    binaries = manifest.get("binaries", {})
    assert "/usr/local/bin/maid-node" in binaries, "missing measured maid-node binary hash"
    assert "/usr/local/bin/uki-seal" in binaries, "missing measured uki-seal binary hash"
    if manifest.get("profile") == "mx":
        for required in (
            "/usr/local/bin/mta-inbound",
            "/usr/local/bin/mta-outbound",
            "/usr/local/bin/monarch",
            "/usr/local/bin/kt-witness",
        ):
            assert required in binaries, f"missing measured binary hash: {required}"
    elif manifest.get("profile") == "edge":
        for required in (
            "/usr/local/bin/elektrine-edge",
            "/usr/local/bin/monarch",
            "/usr/local/bin/kt-witness",
            "/usr/bin/caddy",
        ):
            assert required in binaries, f"missing measured binary hash: {required}"
    elif manifest.get("profile") == "node":
        for required in (
            "/usr/local/bin/elektrine-edge",
            "/usr/local/bin/elektrine-dns-mirror",
            "/usr/local/bin/mta-inbound",
            "/usr/local/bin/mta-outbound",
            "/usr/local/bin/monarch",
            "/usr/local/bin/kt-witness",
            "/usr/bin/caddy",
            "/usr/local/sbin/elektrine-node-bootstrap",
        ):
            assert required in binaries, f"missing measured binary hash: {required}"

    print(
        f"Verified sealed UKI manifest ({manifest.get('profile')}: "
        f"{len(pkgs)} packages, {len(binaries)} measured binaries)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
