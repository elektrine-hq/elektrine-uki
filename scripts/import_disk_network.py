#!/usr/bin/env python3
"""Safely import validated network settings from a read-only disk into systemd-networkd."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import os
import re
import sys

IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,15}$")
MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
VIRTUAL_PREFIXES = ("wg", "wt", "docker", "br-", "veth", "virbr", "tun", "tap")
IGNORED_IFUPDOWN_KEYS = frozenset({"pre-up", "up", "post-up", "pre-down", "down", "post-down"})
PROTECTED_ROUTE_NETWORKS = (
    # WireGuard CGNAT mesh - unmeasured disk routes must never hijack mesh traffic.
    ipaddress.ip_network("100.64.0.0/10"),
    # Loopback and link-local ranges.
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    # Baked measured DoT resolvers (Quad9 + Mullvad) - disk routes must not redirect DoT.
    ipaddress.ip_network("9.9.9.9/32"),
    ipaddress.ip_network("149.112.112.112/32"),
    ipaddress.ip_network("2620:fe::fe/128"),
    ipaddress.ip_network("2620:fe::9/128"),
    ipaddress.ip_network("194.242.2.2/32"),
    ipaddress.ip_network("2a07:e340::2/128"),
)


@dataclass
class RouteSpec:
    gateway: str
    destination: str | None = None
    on_link: bool = False


@dataclass
class InterfaceConfig:
    name: str
    mac: str | None = None
    dhcp4: bool = False
    dhcp6: bool = False
    accept_ra: bool | None = None
    addresses: list[str] = field(default_factory=list)
    gateways: list[tuple[str, bool]] = field(default_factory=list)
    routes: list[RouteSpec] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)
    mtu: int | None = None

    def merge_from(self, other: "InterfaceConfig") -> None:
        if not self.mac and other.mac:
            self.mac = other.mac
        self.dhcp4 = self.dhcp4 or other.dhcp4
        self.dhcp6 = self.dhcp6 or other.dhcp6
        if other.accept_ra is not None:
            self.accept_ra = other.accept_ra if self.accept_ra is None else (self.accept_ra or other.accept_ra)
        for addr in other.addresses:
            if addr not in self.addresses:
                self.addresses.append(addr)
        for gw in other.gateways:
            if gw not in self.gateways:
                self.gateways.append(gw)
        for route in other.routes:
            if route not in self.routes:
                self.routes.append(route)
        for dns in other.dns:
            if dns not in self.dns:
                self.dns.append(dns)
        if other.mtu is not None:
            self.mtu = other.mtu

    def has_content(self) -> bool:
        return bool(
            self.dhcp4
            or self.dhcp6
            or self.accept_ra is True
            or self.addresses
            or self.gateways
            or self.routes
            or self.dns
            or self.mtu is not None
        )


def is_ignored_iface(name: str) -> bool:
    clean = name.strip()
    if not clean or clean == "lo" or not IFACE_NAME_RE.fullmatch(clean):
        return True
    return clean.startswith(VIRTUAL_PREFIXES)


def safe_read_text(path: str) -> str | None:
    if os.path.islink(path) or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return None


def list_safe_files(directory: str, suffixes: tuple[str, ...] | None = None) -> list[str]:
    if os.path.islink(directory) or not os.path.isdir(directory):
        return []
    out: list[str] = []
    for entry in sorted(os.listdir(directory)):
        if entry.startswith("."):
            continue
        full = os.path.join(directory, entry)
        if os.path.islink(full) or not os.path.isfile(full):
            continue
        if suffixes is not None and not entry.endswith(suffixes):
            continue
        out.append(full)
    return out


def validate_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def validate_cidr(value: str, netmask: str | None = None) -> str | None:
    raw = value.strip()
    if not raw:
        return None
    if "/" not in raw and netmask:
        mask_str = netmask.strip()
        try:
            net = ipaddress.IPv4Network(f"0.0.0.0/{mask_str}")
            raw = f"{raw}/{net.prefixlen}"
        except ValueError:
            if mask_str.isdigit() and 0 <= int(mask_str) <= 128:
                raw = f"{raw}/{mask_str}"
    if "/" not in raw:
        try:
            ip = ipaddress.ip_address(raw)
            prefix = 24 if ip.version == 4 else 64
            raw = f"{ip}/{prefix}"
        except ValueError:
            return None
    try:
        iface = ipaddress.ip_interface(raw)
        return str(iface)
    except ValueError:
        return None


def validate_network(value: str) -> str | None:
    raw = value.strip().lower()
    if raw in ("default", "0.0.0.0/0", "::/0"):
        return raw
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        return None


def validate_mtu(value: object) -> int | None:
    try:
        mtu = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    if 576 <= mtu <= 9000:
        return mtu
    return None


def validate_mac(value: object) -> str | None:
    raw = str(value or "").strip()
    if MAC_RE.fullmatch(raw):
        return raw.lower()
    return None


def parse_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    s = str(value or "").strip().lower()
    if s in ("yes", "true", "on", "1"):
        return True
    if s in ("no", "false", "off", "0"):
        return False
    return None


def add_gateway(cfg: InterfaceConfig, gw: str, on_link: bool = False) -> None:
    ip = validate_ip(gw)
    if not ip:
        return
    for idx, (existing_gw, existing_onlink) in enumerate(cfg.gateways):
        if existing_gw == ip:
            if on_link and not existing_onlink:
                cfg.gateways[idx] = (existing_gw, True)
            return
    cfg.gateways.append((ip, on_link))


def is_protected_route_destination(net_str: str) -> bool:
    try:
        target = ipaddress.ip_network(net_str, strict=False)
    except ValueError:
        return True
    if target.prefixlen == 0:
        return False
    return any(
        target.version == protected.version and target.overlaps(protected)
        for protected in PROTECTED_ROUTE_NETWORKS
    )


def add_route(cfg: InterfaceConfig, dest: str | None, gw: str, on_link: bool = False) -> None:
    gw_ip = validate_ip(gw)
    if not gw_ip:
        return
    if dest is None or dest.strip().lower() in ("default", "0.0.0.0/0", "::/0"):
        add_gateway(cfg, gw_ip, on_link=on_link)
        return
    net = validate_network(dest)
    if not net or is_protected_route_destination(net):
        return
    route = RouteSpec(gateway=gw_ip, destination=net, on_link=on_link)
    if route not in cfg.routes:
        cfg.routes.append(route)


def add_dns(_cfg: InterfaceConfig, _values: list[str] | str) -> None:
    # Unmeasured host disks must never inject DNS resolvers; systemd-resolved uses
    # the measured DoT config in /etc/systemd/resolved.conf.d/elektrine-dot.conf.
    return None


def parse_systemd_network_files(mount_dir: str) -> list[InterfaceConfig]:
    net_dir = os.path.join(mount_dir, "etc", "systemd", "network")
    files = list_safe_files(net_dir, suffixes=(".network",))
    configs: list[InterfaceConfig] = []

    for path in files:
        text = safe_read_text(path)
        if not text:
            continue

        match_names: list[str] = []
        match_mac: str | None = None
        section = ""
        cfg = InterfaceConfig(name="")
        route_gw: str | None = None
        route_dest: str | None = None
        route_onlink = False

        def flush_route() -> None:
            nonlocal route_gw, route_dest, route_onlink
            if route_gw:
                add_route(cfg, route_dest, route_gw, on_link=route_onlink)
            route_gw = None
            route_dest = None
            route_onlink = False

        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            if line.startswith("[") and line.endswith("]"):
                if section == "Route":
                    flush_route()
                section = line[1:-1].strip()
                continue
            if "=" not in line:
                continue
            key, val = (p.strip() for p in line.split("=", 1))
            if section == "Match":
                if key == "Name":
                    match_names.extend(p for p in val.split() if p)
                elif key == "MACAddress":
                    match_mac = validate_mac(val) or match_mac
            elif section == "Network":
                if key == "DHCP":
                    v = val.lower()
                    if v == "yes":
                        cfg.dhcp4 = True
                        cfg.dhcp6 = True
                    elif v == "ipv4":
                        cfg.dhcp4 = True
                    elif v == "ipv6":
                        cfg.dhcp6 = True
                elif key == "IPv6AcceptRA":
                    parsed = parse_bool(val)
                    if parsed is not None:
                        cfg.accept_ra = parsed
                elif key == "Address":
                    cidr = validate_cidr(val)
                    if cidr and cidr not in cfg.addresses:
                        cfg.addresses.append(cidr)
                elif key == "Gateway":
                    add_gateway(cfg, val, on_link=False)
                elif key == "DNS":
                    add_dns(cfg, val)
                elif key == "MTUBytes":
                    mtu = validate_mtu(val)
                    if mtu is not None:
                        cfg.mtu = mtu
            elif section == "Address":
                if key == "Address":
                    cidr = validate_cidr(val)
                    if cidr and cidr not in cfg.addresses:
                        cfg.addresses.append(cidr)
            elif section == "Route":
                if key == "Gateway":
                    route_gw = val
                elif key == "Destination":
                    route_dest = val
                elif key == "GatewayOnLink":
                    route_onlink = parse_bool(val) is True

        if section == "Route":
            flush_route()

        iface_name = next((n for n in match_names if not is_ignored_iface(n)), "")
        if not iface_name:
            if any(n == "lo" or n.startswith(VIRTUAL_PREFIXES) for n in match_names):
                continue
            iface_name = re.sub(r"[^a-zA-Z0-9._:-]+", "", os.path.basename(path)[:-8])[:15] or "eth0"
        cfg.name = iface_name
        cfg.mac = match_mac
        if cfg.has_content():
            configs.append(cfg)

    return configs


def _strip_yaml_comment(line: str) -> str:
    in_quote: str | None = None
    out: list[str] = []
    for ch in line:
        if ch in ('"', "'"):
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == "#" and in_quote is None:
            break
        out.append(ch)
    return "".join(out).rstrip()


def _parse_scalar(raw: str) -> object:
    val = raw.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        return val[1:-1]
    low = val.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    return val


def _split_yaml_kv(text: str) -> tuple[str, str] | None:
    in_quote: str | None = None
    for idx, ch in enumerate(text):
        if ch in ('"', "'"):
            if in_quote == ch:
                in_quote = None
            elif in_quote is None:
                in_quote = ch
        elif ch == ":" and in_quote is None:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip().strip('"').strip("'"), text[idx + 1 :].strip()
    return None


def _fallback_parse_yaml(text: str) -> dict:
    raw_lines: list[tuple[int, str]] = []
    for raw in text.splitlines():
        cleaned = _strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        raw_lines.append((indent, cleaned.strip()))

    def parse_block(idx: int, min_indent: int) -> tuple[object, int]:
        if idx >= len(raw_lines):
            return {}, idx
        if raw_lines[idx][1].startswith("- "):
            items: list[object] = []
            list_indent = raw_lines[idx][0]
            while idx < len(raw_lines) and raw_lines[idx][0] == list_indent and raw_lines[idx][1].startswith("- "):
                rest = raw_lines[idx][1][2:].strip()
                idx += 1
                kv = _split_yaml_kv(rest)
                if kv is not None:
                    k, val = kv
                    obj: dict[str, object] = {}
                    obj[k] = _parse_scalar(val) if val else {}
                    while idx < len(raw_lines) and raw_lines[idx][0] > list_indent:
                        sub_kv = _split_yaml_kv(raw_lines[idx][1])
                        if sub_kv is not None:
                            sub_k, sub_v = sub_kv
                            obj[sub_k] = _parse_scalar(sub_v) if sub_v else {}
                        idx += 1
                    items.append(obj)
                else:
                    items.append(_parse_scalar(rest))
            return items, idx

        mapping: dict[str, object] = {}
        while idx < len(raw_lines) and raw_lines[idx][0] >= min_indent:
            indent, content = raw_lines[idx]
            if indent > min_indent or content.startswith("- "):
                break
            kv = _split_yaml_kv(content)
            if kv is None:
                break
            key, val = kv
            idx += 1
            if val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                mapping[key] = [_parse_scalar(p) for p in inner.split(",") if p.strip()] if inner else []
            elif val:
                mapping[key] = _parse_scalar(val)
            else:
                if idx < len(raw_lines) and (
                    raw_lines[idx][0] > indent
                    or (raw_lines[idx][0] == indent and raw_lines[idx][1].startswith("- "))
                ):
                    child, idx = parse_block(idx, raw_lines[idx][0])
                    mapping[key] = child
                else:
                    mapping[key] = {}
        return mapping, idx

    if not raw_lines:
        return {}
    parsed, _ = parse_block(0, raw_lines[0][0])
    return parsed if isinstance(parsed, dict) else {}


def _load_yaml_dict(text: str) -> dict:
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        return _fallback_parse_yaml(text)
    except Exception:
        return {}


def parse_netplan_files(mount_dir: str) -> list[InterfaceConfig]:
    netplan_dir = os.path.join(mount_dir, "etc", "netplan")
    files = list_safe_files(netplan_dir, suffixes=(".yaml", ".yml"))
    cidata_netcfg = os.path.join(mount_dir, "network-config")
    if not os.path.islink(cidata_netcfg) and os.path.isfile(cidata_netcfg):
        files.append(cidata_netcfg)
    merged: dict[str, InterfaceConfig] = {}

    for path in files:
        text = safe_read_text(path)
        if not text:
            continue
        doc = _load_yaml_dict(text)
        network = doc.get("network")
        if isinstance(network, dict):
            ethernets = network.get("ethernets")
        else:
            ethernets = doc.get("ethernets")
        if not isinstance(ethernets, dict):
            continue

        for raw_iface, spec in ethernets.items():
            iface = str(raw_iface).strip()
            if is_ignored_iface(iface) or not isinstance(spec, dict):
                continue

            cfg = InterfaceConfig(name=iface)
            match = spec.get("match")
            if isinstance(match, dict):
                cfg.mac = validate_mac(match.get("macaddress"))

            d4 = parse_bool(spec.get("dhcp4"))
            d6 = parse_bool(spec.get("dhcp6"))
            ara = parse_bool(spec.get("accept-ra"))
            if d4 is True:
                cfg.dhcp4 = True
            if d6 is True:
                cfg.dhcp6 = True
            if ara is not None:
                cfg.accept_ra = ara

            mtu = validate_mtu(spec.get("mtu"))
            if mtu is not None:
                cfg.mtu = mtu

            addrs = spec.get("addresses")
            if isinstance(addrs, list):
                for item in addrs:
                    cidr = validate_cidr(str(item))
                    if cidr and cidr not in cfg.addresses:
                        cfg.addresses.append(cidr)

            for gw_key in ("gateway4", "gateway6"):
                gw_val = spec.get(gw_key)
                if gw_val:
                    add_gateway(cfg, str(gw_val), on_link=False)

            routes = spec.get("routes")
            if isinstance(routes, list):
                for route in routes:
                    if not isinstance(route, dict):
                        continue
                    via = route.get("via")
                    to = route.get("to")
                    on_link = parse_bool(route.get("on-link")) is True
                    if via:
                        add_route(cfg, str(to) if to is not None else None, str(via), on_link=on_link)

            ns = spec.get("nameservers")
            if isinstance(ns, dict):
                ns_addrs = ns.get("addresses")
                if isinstance(ns_addrs, list):
                    add_dns(cfg, [str(a) for a in ns_addrs])

            if cfg.has_content():
                if iface in merged:
                    merged[iface].merge_from(cfg)
                else:
                    merged[iface] = cfg

    return list(merged.values())


def _unwrap_ifupdown_lines(text: str) -> list[str]:
    out: list[str] = []
    buf = ""
    for raw in text.splitlines():
        no_comment = raw.split("#", 1)[0].rstrip()
        if not no_comment.strip():
            if buf:
                out.append(buf)
                buf = ""
            continue
        if no_comment.endswith("\\"):
            buf += no_comment[:-1] + " "
        else:
            buf += no_comment
            out.append(buf)
            buf = ""
    if buf:
        out.append(buf)
    return out


def parse_interfaces_files(mount_dir: str) -> list[InterfaceConfig]:
    paths: list[str] = []
    main_file = os.path.join(mount_dir, "etc", "network", "interfaces")
    if not os.path.islink(main_file) and os.path.isfile(main_file):
        paths.append(main_file)
    inc_dir = os.path.join(mount_dir, "etc", "network", "interfaces.d")
    for p in list_safe_files(inc_dir):
        if ".dpkg-" not in os.path.basename(p):
            paths.append(p)

    merged: dict[str, InterfaceConfig] = {}

    for path in paths:
        text = safe_read_text(path)
        if not text:
            continue

        cur_iface: str | None = None
        cur_family: str | None = None
        cur_method: str | None = None
        cur_attrs: list[tuple[str, str]] = []

        def flush_stanza() -> None:
            nonlocal cur_iface, cur_family, cur_method, cur_attrs
            if not cur_iface or is_ignored_iface(cur_iface):
                cur_iface = None
                cur_attrs = []
                return

            cfg = InterfaceConfig(name=cur_iface)
            attr_map: dict[str, list[str]] = {}
            for k, v in cur_attrs:
                attr_map.setdefault(k, []).append(v)

            if cur_method == "dhcp":
                if cur_family == "inet":
                    cfg.dhcp4 = True
                elif cur_family == "inet6":
                    cfg.dhcp6 = True
            elif cur_method == "auto" and cur_family == "inet6":
                cfg.accept_ra = True
            elif cur_method == "static":
                netmask = attr_map.get("netmask", [None])[-1]
                for addr_val in attr_map.get("address", []):
                    cidr = validate_cidr(addr_val, netmask=netmask)
                    if cidr and cidr not in cfg.addresses:
                        cfg.addresses.append(cidr)
                for ptp_val in attr_map.get("pointopoint", []):
                    add_gateway(cfg, ptp_val, on_link=True)
                for gw_val in attr_map.get("gateway", []):
                    add_gateway(cfg, gw_val, on_link=False)
                for dns_val in attr_map.get("dns-nameservers", []):
                    add_dns(cfg, dns_val)
                if "mtu" in attr_map:
                    mtu = validate_mtu(attr_map["mtu"][-1])
                    if mtu is not None:
                        cfg.mtu = mtu
                if "hwaddress" in attr_map:
                    parts = attr_map["hwaddress"][-1].split()
                    if parts:
                        cfg.mac = validate_mac(parts[-1])

            if cfg.has_content():
                if cur_iface in merged:
                    merged[cur_iface].merge_from(cfg)
                else:
                    merged[cur_iface] = cfg

            cur_iface = None
            cur_attrs = []

        for line in _unwrap_ifupdown_lines(text):
            tokens = line.strip().split()
            if not tokens:
                continue
            kw = tokens[0].lower()
            if kw in ("auto", "allow-hotplug", "allow-auto", "mapping", "source", "source-directory"):
                flush_stanza()
                continue
            if kw == "iface" and len(tokens) >= 4:
                flush_stanza()
                cur_iface = tokens[1]
                cur_family = tokens[2].lower()
                cur_method = tokens[3].lower()
                continue
            if cur_iface:
                if kw in IGNORED_IFUPDOWN_KEYS:
                    continue
                val = " ".join(tokens[1:])
                cur_attrs.append((kw, val))

        flush_stanza()

    return list(merged.values())


def import_network_configs(mount_dir: str) -> list[InterfaceConfig]:
    for parser in (parse_systemd_network_files, parse_netplan_files, parse_interfaces_files):
        parsed = parser(mount_dir)
        if parsed:
            return parsed
    return []


def gateway_needs_onlink(gw_ip_str: str, addresses: list[str], on_link_hint: bool) -> bool:
    if on_link_hint:
        return True
    gw_ip = ipaddress.ip_address(gw_ip_str)
    same_family_nets = []
    for addr_str in addresses:
        iface = ipaddress.ip_interface(addr_str)
        if iface.version == gw_ip.version:
            same_family_nets.append(iface.network)
    if not same_family_nets:
        return True
    return not any(gw_ip in net for net in same_family_nets)


def render_network_unit(cfg: InterfaceConfig, single_iface: bool) -> str:
    lines = ["[Match]"]
    if single_iface:
        lines.append("Name=eth* en*")
    elif cfg.mac:
        lines.append(f"MACAddress={cfg.mac}")
    else:
        lines.append(f"Name={cfg.name}")

    lines.append("")
    lines.append("[Network]")
    if cfg.dhcp4 and cfg.dhcp6:
        lines.append("DHCP=yes")
    elif cfg.dhcp4:
        lines.append("DHCP=ipv4")
    elif cfg.dhcp6:
        lines.append("DHCP=ipv6")
    elif cfg.addresses:
        lines.append("DHCP=no")

    if cfg.accept_ra is True:
        lines.append("IPv6AcceptRA=yes")
    elif cfg.accept_ra is False:
        lines.append("IPv6AcceptRA=no")
    elif not cfg.dhcp6 and any(ipaddress.ip_interface(a).version == 6 for a in cfg.addresses):
        lines.append("IPv6AcceptRA=no")

    if cfg.mtu is not None:
        lines.append(f"MTUBytes={cfg.mtu}")

    lines.extend(["", "[DHCPv4]", "UseDNS=no", "", "[IPv6AcceptRA]", "UseDNS=no"])

    for addr in cfg.addresses:
        lines.append("")
        lines.append("[Address]")
        lines.append(f"Address={addr}")

    for gw_ip, on_link_hint in cfg.gateways:
        lines.append("")
        lines.append("[Route]")
        lines.append(f"Gateway={gw_ip}")
        if gateway_needs_onlink(gw_ip, cfg.addresses, on_link_hint):
            lines.append("GatewayOnLink=yes")

    for route in cfg.routes:
        lines.append("")
        lines.append("[Route]")
        if route.destination:
            lines.append(f"Destination={route.destination}")
        lines.append(f"Gateway={route.gateway}")
        if gateway_needs_onlink(route.gateway, cfg.addresses, route.on_link):
            lines.append("GatewayOnLink=yes")

    return "\n".join(lines) + "\n"


def write_network_units(mount_dir: str, out_dir: str) -> list[str]:
    configs = import_network_configs(mount_dir)
    if not configs:
        return []

    os.makedirs(out_dir, exist_ok=True)
    for entry in os.listdir(out_dir):
        if entry.startswith("10-elektrine-disk-") and entry.endswith(".network"):
            os.remove(os.path.join(out_dir, entry))

    single = len(configs) == 1
    written: list[str] = []
    for idx, cfg in enumerate(configs, start=1):
        safe_name = re.sub(r"[^a-zA-Z0-9_-]+", "_", cfg.name) or "iface"
        filename = f"10-elektrine-disk-{idx:02d}-{safe_name}.network"
        out_path = os.path.join(out_dir, filename)
        rendered = render_network_unit(cfg, single_iface=single)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        os.chmod(out_path, 0o644)
        written.append(out_path)
    return written


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("Usage: import_disk_network.py <mount_dir> <out_dir>", file=sys.stderr)
        return 1
    write_network_units(argv[1], argv[2])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
