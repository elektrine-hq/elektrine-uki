#!/usr/bin/env python3
"""Safely import static kernel WireGuard config (wg-mesh) into systemd-networkd."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import grp
import ipaddress
import os
import re
import sys

WG_KEY_LEN_BYTES = 32
CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
ALLOWED_SECTIONS = frozenset({"interface", "peer"})
INTERFACE_KEYS = frozenset({"privatekey", "address", "listenport"})
PEER_KEYS = frozenset({"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"})
FORBIDDEN_HOOK_KEYS = frozenset({"preup", "postup", "predown", "postdown", "table", "saveconfig", "fwmark", "dns", "mtu"})
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


class WireGuardConfigError(ValueError):
    """Raised when the WireGuard configuration violates sealed UKI policy."""


@dataclass
class PeerConfig:
    public_key: str
    allowed_ips: list[str]
    preshared_key: str | None = None
    endpoint: str | None = None
    persistent_keepalive: int = 25


@dataclass
class WireGuardConfig:
    private_key: str
    addresses: list[str]
    listen_port: int = 51820
    peers: list[PeerConfig] = field(default_factory=list)


def validate_wg_key(raw: str, label: str) -> str:
    val = raw.strip()
    if len(val) != 44 or "\n" in val or "\r" in val:
        raise WireGuardConfigError(f"invalid WireGuard {label} format")
    try:
        decoded = base64.b64decode(val, validate=True)
    except Exception as exc:
        raise WireGuardConfigError(f"invalid base64 in WireGuard {label}") from exc
    if len(decoded) != WG_KEY_LEN_BYTES or decoded == b"\x00" * WG_KEY_LEN_BYTES:
        raise WireGuardConfigError(f"invalid WireGuard {label} length or zero key")
    return val


def validate_cgnat_cidr(raw: str, field_name: str) -> str:
    val = raw.strip()
    if not val:
        raise WireGuardConfigError(f"empty {field_name} entry")
    try:
        iface = ipaddress.ip_interface(val)
    except ValueError as exc:
        raise WireGuardConfigError(f"invalid CIDR in {field_name}: {val}") from exc
    if iface.version != 4 or not iface.network.subnet_of(CGNAT_NET):
        raise WireGuardConfigError(
            f"{field_name} CIDR {val} must be strictly within RFC 6598 CGNAT 100.64.0.0/10"
        )
    return str(iface)


def validate_port(raw: str, field_name: str) -> int:
    try:
        port = int(raw.strip())
    except ValueError as exc:
        raise WireGuardConfigError(f"invalid integer for {field_name}") from exc
    if not (1 <= port <= 65535):
        raise WireGuardConfigError(f"{field_name} out of range 1..65535")
    return port


def validate_keepalive(raw: str) -> int:
    try:
        secs = int(raw.strip())
    except ValueError as exc:
        raise WireGuardConfigError("invalid integer for PersistentKeepalive") from exc
    if not (0 <= secs <= 600):
        raise WireGuardConfigError("PersistentKeepalive out of range 0..600")
    return secs


def validate_endpoint(raw: str) -> str:
    val = raw.strip()
    if not val or any(ch.isspace() or ch in "$`|;&<>\\" for ch in val):
        raise WireGuardConfigError("invalid characters in Peer Endpoint")

    if val.startswith("["):
        if "]:" not in val:
            raise WireGuardConfigError("invalid bracketed IPv6 Endpoint")
        host_part, port_part = val[1:].split("]:", 1)
        try:
            ip6 = ipaddress.IPv6Address(host_part)
        except ValueError as exc:
            raise WireGuardConfigError("invalid IPv6 address in Peer Endpoint") from exc
        if ip6.is_unspecified or ip6.is_multicast:
            raise WireGuardConfigError("disallowed IPv6 address in Peer Endpoint")
        port = validate_port(port_part, "Endpoint port")
        return f"[{ip6}]:{port}"

    if ":" not in val:
        raise WireGuardConfigError("Peer Endpoint must be host:port")
    host_part, port_part = val.rsplit(":", 1)
    port = validate_port(port_part, "Endpoint port")

    try:
        ip4 = ipaddress.IPv4Address(host_part)
        if ip4.is_unspecified or ip4.is_multicast or ip4.is_loopback:
            raise WireGuardConfigError("disallowed IPv4 address in Peer Endpoint")
        return f"{ip4}:{port}"
    except ValueError:
        pass

    if not HOSTNAME_RE.fullmatch(host_part):
        raise WireGuardConfigError("invalid hostname in Peer Endpoint")
    return f"{host_part}:{port}"


def parse_wireguard_config(text: str) -> WireGuardConfig:
    section: str | None = None
    iface_raw: dict[str, str] = {}
    seen_iface = False
    peers_raw: list[dict[str, str]] = []
    cur_peer: dict[str, str] | None = None

    for raw_line in text.splitlines():
        no_comment = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not no_comment:
            continue

        if no_comment.startswith("[") and no_comment.endswith("]"):
            sec_name = no_comment[1:-1].strip().lower()
            if sec_name not in ALLOWED_SECTIONS:
                raise WireGuardConfigError(f"unsupported section [{no_comment[1:-1].strip()}]")
            if sec_name == "interface":
                if seen_iface:
                    raise WireGuardConfigError("multiple [Interface] sections are not allowed")
                seen_iface = True
                section = "interface"
                cur_peer = None
            else:
                section = "peer"
                cur_peer = {}
                peers_raw.append(cur_peer)
            continue

        if "=" not in no_comment or section is None:
            raise WireGuardConfigError("invalid line outside [Interface]/[Peer] section")

        raw_key, raw_val = no_comment.split("=", 1)
        key = raw_key.strip().lower()
        val = raw_val.strip()

        if key in FORBIDDEN_HOOK_KEYS:
            raise WireGuardConfigError(f"forbidden directive {raw_key.strip()} in WireGuard config")

        if section == "interface":
            if key not in INTERFACE_KEYS:
                raise WireGuardConfigError(f"unknown [Interface] directive {raw_key.strip()}")
            if key == "address" and "address" in iface_raw:
                iface_raw["address"] = f"{iface_raw['address']},{val}"
            else:
                iface_raw[key] = val
        elif section == "peer" and cur_peer is not None:
            if key not in PEER_KEYS:
                raise WireGuardConfigError(f"unknown [Peer] directive {raw_key.strip()}")
            if key == "allowedips" and "allowedips" in cur_peer:
                cur_peer["allowedips"] = f"{cur_peer['allowedips']},{val}"
            else:
                cur_peer[key] = val

    if not seen_iface:
        raise WireGuardConfigError("missing [Interface] section")
    if "privatekey" not in iface_raw:
        raise WireGuardConfigError("missing [Interface] PrivateKey")
    if "address" not in iface_raw:
        raise WireGuardConfigError("missing [Interface] Address")

    priv_key = validate_wg_key(iface_raw["privatekey"], "PrivateKey")
    addresses: list[str] = []
    for item in iface_raw["address"].split(","):
        if not item.strip():
            continue
        cidr = validate_cgnat_cidr(item, "Interface Address")
        if cidr not in addresses:
            addresses.append(cidr)
    if not addresses:
        raise WireGuardConfigError("no valid CGNAT Address in [Interface]")

    listen_port = 51820
    if "listenport" in iface_raw:
        listen_port = validate_port(iface_raw["listenport"], "ListenPort")

    peers: list[PeerConfig] = []
    for raw_peer in peers_raw:
        if "publickey" not in raw_peer:
            raise WireGuardConfigError("missing [Peer] PublicKey")
        if "allowedips" not in raw_peer:
            raise WireGuardConfigError("missing [Peer] AllowedIPs")
        pubkey = validate_wg_key(raw_peer["publickey"], "Peer PublicKey")
        psk = validate_wg_key(raw_peer["presharedkey"], "Peer PresharedKey") if "presharedkey" in raw_peer else None
        allowed_ips: list[str] = []
        for item in raw_peer["allowedips"].split(","):
            if not item.strip():
                continue
            cidr = validate_cgnat_cidr(item, "Peer AllowedIPs")
            if cidr not in allowed_ips:
                allowed_ips.append(cidr)
        if not allowed_ips:
            raise WireGuardConfigError("no valid CGNAT AllowedIPs in [Peer]")
        endpoint = validate_endpoint(raw_peer["endpoint"]) if "endpoint" in raw_peer else None
        keepalive = (
            validate_keepalive(raw_peer["persistentkeepalive"])
            if "persistentkeepalive" in raw_peer
            else 25
        )
        peers.append(
            PeerConfig(
                public_key=pubkey,
                allowed_ips=allowed_ips,
                preshared_key=psk,
                endpoint=endpoint,
                persistent_keepalive=keepalive,
            )
        )

    if not peers:
        raise WireGuardConfigError("at least one valid [Peer] block is required")

    return WireGuardConfig(
        private_key=priv_key,
        addresses=addresses,
        listen_port=listen_port,
        peers=peers,
    )


def _lookup_networkd_gid() -> int | None:
    try:
        return grp.getgrnam("systemd-network").gr_gid
    except KeyError:
        return None


def _write_secret_file(path: str, content: str, networkd_gid: int | None) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    mode = 0o640 if networkd_gid is not None else 0o600
    fd = os.open(path, flags, mode)
    try:
        os.fchmod(fd, mode)
        if networkd_gid is not None:
            try:
                os.fchown(fd, 0, networkd_gid)
            except PermissionError:
                pass
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def render_netdev(cfg: WireGuardConfig, privkey_path: str, psk_paths: dict[int, str]) -> str:
    lines = [
        "[NetDev]",
        "Name=wg-mesh",
        "Kind=wireguard",
        "",
        "[WireGuard]",
        f"ListenPort={cfg.listen_port}",
        f"PrivateKeyFile={privkey_path}",
    ]
    for idx, peer in enumerate(cfg.peers, start=1):
        lines.extend(
            [
                "",
                "[WireGuardPeer]",
                f"PublicKey={peer.public_key}",
            ]
        )
        if idx in psk_paths:
            lines.append(f"PresharedKeyFile={psk_paths[idx]}")
        for cidr in peer.allowed_ips:
            lines.append(f"AllowedIPs={cidr}")
        if peer.endpoint:
            lines.append(f"Endpoint={peer.endpoint}")
        if peer.persistent_keepalive > 0:
            lines.append(f"PersistentKeepalive={peer.persistent_keepalive}")
    return "\n".join(lines) + "\n"


def render_network(cfg: WireGuardConfig) -> str:
    lines = [
        "[Match]",
        "Name=wg-mesh",
        "",
        "[Link]",
        "RequiredForOnline=no",
        "",
        "[Network]",
        "ConfigureWithoutCarrier=yes",
    ]
    for addr in cfg.addresses:
        lines.append(f"Address={addr}")
    return "\n".join(lines) + "\n"


def import_wireguard_config(conf_path: str, network_out_dir: str, key_out_dir: str) -> bool:
    if os.path.islink(conf_path):
        raise WireGuardConfigError(f"refusing symlink WireGuard config: {conf_path}")
    if not os.path.exists(conf_path):
        return False
    if not os.path.isfile(conf_path):
        raise WireGuardConfigError(f"WireGuard config is not a regular file: {conf_path}")

    with open(conf_path, "r", encoding="utf-8") as fh:
        raw_text = fh.read(128 * 1024)

    cfg = parse_wireguard_config(raw_text)
    networkd_gid = _lookup_networkd_gid()

    os.makedirs(network_out_dir, exist_ok=True)
    os.makedirs(key_out_dir, exist_ok=True)
    os.chmod(key_out_dir, 0o750 if networkd_gid is not None else 0o700)
    if networkd_gid is not None:
        try:
            os.chown(key_out_dir, 0, networkd_gid)
        except PermissionError:
            pass

    privkey_path = os.path.join(key_out_dir, "wg-mesh.key")
    _write_secret_file(privkey_path, cfg.private_key + "\n", networkd_gid)

    psk_paths: dict[int, str] = {}
    for idx, peer in enumerate(cfg.peers, start=1):
        if peer.preshared_key is not None:
            psk_path = os.path.join(key_out_dir, f"wg-mesh-peer-{idx:02d}.psk")
            _write_secret_file(psk_path, peer.preshared_key + "\n", networkd_gid)
            psk_paths[idx] = psk_path

    netdev_path = os.path.join(network_out_dir, "20-elektrine-wg-mesh.netdev")
    _write_secret_file(netdev_path, render_netdev(cfg, privkey_path, psk_paths), networkd_gid)
    os.chmod(netdev_path, 0o640)

    network_path = os.path.join(network_out_dir, "20-elektrine-wg-mesh.network")
    with open(network_path, "w", encoding="utf-8") as fh:
        fh.write(render_network(cfg))
    os.chmod(network_path, 0o644)

    return True


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(
            "Usage: import_wireguard.py <conf_path> <network_out_dir> <key_out_dir>",
            file=sys.stderr,
        )
        return 2
    try:
        imported = import_wireguard_config(argv[1], argv[2], argv[3])
    except WireGuardConfigError as exc:
        print(f"elektrine-uki-import-wireguard: ERROR {exc}", file=sys.stderr)
        return 1
    if imported:
        print("elektrine-uki-import-wireguard: configured static kernel WireGuard wg-mesh")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
