#!/usr/bin/env bash
# Builds a reproducible RAM-only compressed-squashfs Debian 13 (trixie)
# Unified Kernel Image (no Docker runtime required; fits comfortably in 1.8 GiB RAM).
set -euo pipefail

PROFILE="mx"
OUT_DIR="/out"
WORK_DIR="${UKI_WORK_DIR:-/tmp/uki-build}"
REPO_SRC="${UKI_REPO_SRC:-/src}"
MAID_BIN="${UKI_MAID_BIN:-/usr/local/bin/maid-node}"
EDGE_BIN="${UKI_EDGE_BIN:-/usr/local/bin/elektrine-edge}"
DNS_MIRROR_BIN="${UKI_DNS_MIRROR_BIN:-/usr/local/bin/elektrine-dns-mirror}"
NODE_APPS_BIN="${UKI_NODE_APPS_BIN:-/usr/local/bin/elektrine-node-apps}"
ELEKTRINED_BIN="${UKI_ELEKTRINED_BIN:-/usr/local/bin/elektrined}"
CADDY_BIN="${UKI_CADDY_BIN:-/usr/local/bin/caddy-v2}"
MTA_INBOUND_BIN="${UKI_MTA_INBOUND_BIN:-/usr/local/bin/mta-inbound}"
MTA_OUTBOUND_BIN="${UKI_MTA_OUTBOUND_BIN:-/usr/local/bin/mta-outbound}"
MONARCH_BIN="${UKI_MONARCH_BIN:-/usr/local/bin/monarch}"
KT_WITNESS_BIN="${UKI_KT_WITNESS_BIN:-/usr/local/bin/kt-witness}"
UKI_SEAL_BIN="${UKI_SEAL_BIN:-/usr/local/bin/uki-seal}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
UKI_DEBIAN_SNAPSHOT="${UKI_DEBIAN_SNAPSHOT:-}"
if [[ -n "$UKI_DEBIAN_SNAPSHOT" ]]; then
  if [[ ! "$UKI_DEBIAN_SNAPSHOT" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
    echo "ERROR: invalid UKI_DEBIAN_SNAPSHOT (expected YYYYMMDDTHHMMSSZ): $UKI_DEBIAN_SNAPSHOT" >&2
    exit 1
  fi
  DEBIAN_MIRROR="${UKI_DEBIAN_MIRROR:-https://snapshot.debian.org/archive/debian/${UKI_DEBIAN_SNAPSHOT}}"
else
  DEBIAN_MIRROR="${UKI_DEBIAN_MIRROR:-https://deb.debian.org/debian}"
fi
UKI_BOOTSTRAP_PUBKEY="${UKI_BOOTSTRAP_PUBKEY:-}"
UKI_BUILDER_DEBIAN_SNAPSHOT="${UKI_BUILDER_DEBIAN_SNAPSHOT:-}"
if [[ -n "$UKI_BUILDER_DEBIAN_SNAPSHOT" && ! "$UKI_BUILDER_DEBIAN_SNAPSHOT" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]; then
  echo "ERROR: invalid UKI_BUILDER_DEBIAN_SNAPSHOT (expected YYYYMMDDTHHMMSSZ): $UKI_BUILDER_DEBIAN_SNAPSHOT" >&2
  exit 1
fi
UKI_VCPU_COUNT="${UKI_VCPU_COUNT:-1}"
UKI_VCPU_TYPE="${UKI_VCPU_TYPE:-EPYC-Milan}"
UKI_OVMF_SHA256="${UKI_OVMF_SHA256:-}"
UKI_MTA_TREE_SHA="${UKI_MTA_TREE_SHA:-baked}"
UKI_MAID_TREE_SHA="${UKI_MAID_TREE_SHA:-baked}"
UKI_SUITE_TREE_SHA="${UKI_SUITE_TREE_SHA:-baked}"
UKI_DIR_TREE_SHA="${UKI_DIR_TREE_SHA:-baked}"
UKI_REQUIRE_SMT_DISABLED="${UKI_REQUIRE_SMT_DISABLED:-0}"
UKI_REQUIRE_MIN_SEQ="${UKI_REQUIRE_MIN_SEQ:-0}"
# Dedicated Edge/DNS-mirror Ed25519 signing pubkey (c421487b...).
UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX="${UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX:-c421487b8aa767c8f4513158953ded84f3dd83042ed47483f2372a83c1c3fa6a}"
if [[ ! "$UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX" =~ ^[0-9a-f]{64}(,[0-9a-f]{64}){0,3}$ ]]; then
  echo "ERROR: invalid UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX (must be 1..4 comma-separated 64-hex keys)" >&2
  exit 1
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="${2:?missing value for --profile}"
      shift 2
      ;;
    --out)
      OUT_DIR="${2:?missing value for --out}"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

case "$PROFILE" in
  mx|maid|edge|node) ;;
  *)
    echo "Unsupported profile: $PROFILE (expected mx, maid, edge, or node)" >&2
    exit 1
    ;;
esac

export SOURCE_DATE_EPOCH
export TZ=UTC
export LC_ALL=C

# Run sealed UKI policy and node bootstrap tests inside the builder container.
bash -n \
  "${REPO_SRC}/deploy/uki/build-rootfs.sh" \
  "${REPO_SRC}/deploy/uki/scripts/elektrine-uki-mount-data.sh" \
  "${REPO_SRC}/deploy/uki/scripts/elektrine-node-bootstrap.sh" \
  "${REPO_SRC}/deploy/uki/scripts/test_node_bootstrap.sh"
UKI_SEAL_TEST_BIN="${UKI_SEAL_TEST_BIN:-/usr/local/libexec/uki-seal-test}"
if [[ ! -x "$UKI_SEAL_TEST_BIN" ]]; then
  UKI_SEAL_TEST_BIN="$UKI_SEAL_BIN"
fi
UKI_SEAL_BIN="$UKI_SEAL_TEST_BIN" bash "${REPO_SRC}/deploy/uki/scripts/test_node_bootstrap.sh"
python3 -m unittest discover -s "${REPO_SRC}/deploy/uki/scripts" -p 'test_*.py' -v

ROOTFS="${WORK_DIR}/rootfs"
STAGE1="${WORK_DIR}/stage1"
rm -rf "$WORK_DIR"
mkdir -p "$ROOTFS" "$STAGE1" "$OUT_DIR"

# Sealed operator-zero-trust package set:
# - NO openssh-server, NO sudo, NO cloud-init, NO netplan.io (prevents interactive
#   post-boot root login and untrusted provider/metadata runcmd execution).
# - NO python3, NO python3-yaml, NO curl, NO jq: all boot-time disk/network/WG
#   importers, ECH export, ACME DNS-01, attested RAM bootstrap, and dedicated-node
#   attestation/bootstrap helpers are compiled into `/usr/local/bin/uki-seal`.
PACKAGES=(
  linux-image-cloud-amd64
  systemd
  systemd-sysv
  udev
  dbus
  iproute2
  iputils-ping
  ca-certificates
  nftables
  wireguard-tools
  procps
  util-linux
  openssl
  kmod
  chrony
  unbound
  dns-root-data
)

# Local validating Unbound runs on every UKI profile (mx, node, edge, maid),
# avoiding third-party DNS resolvers, metadata leakage, and stub-resolver
# UDP truncation bugs. Pure-Rust builtin mta-filter runs in-process.
if [[ "$PROFILE" == "mx" ]]; then
  PACKAGES+=(iptables)
elif [[ "$PROFILE" == "node" ]]; then
  PACKAGES+=(iptables caddy)
elif [[ "$PROFILE" == "edge" ]]; then
  PACKAGES+=(caddy)
elif [[ "$PROFILE" == "maid" ]]; then
  PACKAGES+=(iptables)
fi

PKG_CSV="$(IFS=,; echo "${PACKAGES[*]}")"

MMDEBSTRAP_EXTRA_ARGS=()
if [[ -n "$UKI_DEBIAN_SNAPSHOT" ]]; then
  MMDEBSTRAP_EXTRA_ARGS+=(
    --aptopt='Acquire::Check-Valid-Until "false"'
    --aptopt='Acquire::Retries "3"'
  )
fi

if ! mmdebstrap \
  --mode=root \
  --variant=minbase \
  --arch=amd64 \
  --include="$PKG_CSV" \
  "${MMDEBSTRAP_EXTRA_ARGS[@]}" \
  trixie \
  "$ROOTFS" \
  "$DEBIAN_MIRROR"; then
  # Fail closed when UKI_DEBIAN_SNAPSHOT is pinned so builds never silently
  # degrade into non-reproducible live-mirror snapshots unless the operator
  # explicitly opts out with UKI_DEBIAN_SNAPSHOT_STRICT=0.
  if [[ -n "$UKI_DEBIAN_SNAPSHOT" && "${UKI_DEBIAN_SNAPSHOT_STRICT:-1}" == "0" ]]; then
    echo "WARN: snapshot.debian.org (${UKI_DEBIAN_SNAPSHOT}) unreachable; falling back to http://deb.debian.org/debian (UKI_DEBIAN_SNAPSHOT_STRICT=0)" >&2
    rm -rf "$ROOTFS"
    mkdir -p "$ROOTFS"
    UKI_DEBIAN_SNAPSHOT=""
    DEBIAN_MIRROR="https://deb.debian.org/debian"
    mmdebstrap \
      --mode=root \
      --variant=minbase \
      --arch=amd64 \
      --include="$PKG_CSV" \
      trixie \
      "$ROOTFS" \
      "$DEBIAN_MIRROR"
  else
    echo "ERROR: mmdebstrap failed against pinned Debian snapshot (${UKI_DEBIAN_SNAPSHOT:-none}); refusing silent unpinned fallback (set UKI_DEBIAN_SNAPSHOT_STRICT=0 only to override)" >&2
    exit 1
  fi
fi

# Base directories for measured config, overlays, and agents.
install -d -m 0700 "${ROOTFS}/.uki"
install -d -m 0755 \
  "${ROOTFS}/usr/local/bin" \
  "${ROOTFS}/usr/local/sbin" \
  "${ROOTFS}/usr/local/libexec" \
  "${ROOTFS}/etc/systemd/network" \
  "${ROOTFS}/etc/nftables.d" \
  "${ROOTFS}/etc/sysctl.d" \
  "${ROOTFS}/etc/modprobe.d" \
  "${ROOTFS}/etc/modules-load.d" \
  "${ROOTFS}/etc/systemd/coredump.conf.d" \
  "${ROOTFS}/etc/security/limits.d" \
  "${ROOTFS}/etc/systemd/journald.conf.d" \
  "${ROOTFS}/etc/tmpfiles.d" \
  "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service.d" \
  "${ROOTFS}/etc/systemd/system/sysinit.target.wants" \
  "${ROOTFS}/etc/systemd/system/multi-user.target.wants" \
  "${ROOTFS}/etc/systemd/system/timers.target.wants" \
  "${ROOTFS}/opt/elektrine/certs"

install -m 0755 "$MAID_BIN" "${ROOTFS}/usr/local/bin/maid-node"
install -m 0755 "$UKI_SEAL_BIN" "${ROOTFS}/usr/local/bin/uki-seal"
install -m 0755 "${REPO_SRC}/deploy/uki/scripts/elektrine-uki-mount-data.sh" "${ROOTFS}/usr/local/sbin/elektrine-uki-mount-data"
cat > "${ROOTFS}/usr/local/libexec/elektrine-uki-import-wireguard" <<'EOF'
#!/usr/bin/env bash
exec /usr/local/bin/uki-seal import-wireguard "$@"
EOF
chmod 0755 "${ROOTFS}/usr/local/libexec/elektrine-uki-import-wireguard"
if [[ "$PROFILE" == "mx" ]]; then
  install -m 0755 "${REPO_SRC}/scripts/deploy/sync_mx_cert.sh" "${ROOTFS}/usr/local/sbin/elektrine-cert-sync"
fi
install -m 0755 "${REPO_SRC}/deploy/infra/templates/mx-firewall.sh" "${ROOTFS}/usr/local/sbin/elektrine-firewall"

SIGNED_BOOTSTRAP_ENFORCED="false"
install -d -m 0755 "${ROOTFS}/etc/elektrine"
if [[ -n "$UKI_BOOTSTRAP_PUBKEY" ]]; then
  printf '%s\n' "$UKI_BOOTSTRAP_PUBKEY" > "${ROOTFS}/etc/elektrine/uki-bootstrap-pubkey.ed25519"
  chmod 0444 "${ROOTFS}/etc/elektrine/uki-bootstrap-pubkey.ed25519"
  SIGNED_BOOTSTRAP_ENFORCED="true"
fi
printf '%s\n' "$UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX" > "${ROOTFS}/etc/elektrine/control-plane-pubkey.ed25519"
chmod 0444 "${ROOTFS}/etc/elektrine/control-plane-pubkey.ed25519"

cat > "${ROOTFS}/etc/elektrine-uki-native" <<EOF
profile=${PROFILE}
sealed=true
no_ssh=true
no_pull_agent=true
no_cloud_init=true
sev_snp_sealed_secrets=true
signed_bootstrap_enforced=${SIGNED_BOOTSTRAP_ENFORCED}
forbid_ext4_data=true
lockdown=confidentiality
EOF
chmod 0644 "${ROOTFS}/etc/elektrine-uki-native"

# Render profile-scoped, NIC-agnostic nftables guard with zero hardcoded server IPs.
# Port 22 is unconditionally closed: sealed UKIs have no SSH daemon.
if [[ "$PROFILE" == "mx" ]]; then
  cat > "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft" <<'EOF'
# Elektrine MX public interface guard (universal sealed measured UKI; zero hardcoded IPs or NIC names).
# Dynamic sets are populated at boot by /usr/local/sbin/elektrine-mx-firewall-sets from the
# hardware-sealed WireGuard mesh config and optional KT_WITNESS_ALLOW_CIDRS / SMTP_RATE_EXEMPT_CIDRS.
table inet elektrine_guard {
  set mail_meter_v4 { type ipv4_addr; flags dynamic; timeout 30s; }
  set mail_meter_v6 { type ipv6_addr; flags dynamic; timeout 30s; }
  set kt_witness_allow_v4 { type ipv4_addr; flags interval; }
  set kt_witness_allow_v6 { type ipv6_addr; flags interval; }
  set smtp_exempt_v4 { type ipv4_addr; flags interval; }
  set smtp_exempt_v6 { type ipv6_addr; flags interval; }

  chain tcp_sanity {
    tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop
    tcp flags & (syn|fin|rst|psh|ack|urg) == (fin|syn|rst|psh|ack|urg) counter drop
    tcp flags & (syn|fin) == (syn|fin) counter drop
    tcp flags & (syn|rst) == (syn|rst) counter drop
    tcp flags != syn / fin,syn,rst,ack ct state new counter drop
  }

  chain subnet_rate_guard {
    ip saddr @smtp_exempt_v4 return
    ip6 saddr @smtp_exempt_v6 return
    ip protocol tcp tcp dport 25 update @mail_meter_v4 { ip saddr & 255.255.255.0 limit rate over 60/minute burst 90 packets } counter drop
    ip6 nexthdr tcp tcp dport 25 update @mail_meter_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 60/minute burst 90 packets } counter drop
  }

  chain public_input {
    type filter hook input priority -10; policy accept;
    iifname "lo" return
    iifname "wg*" return
    iifname "wgt*" return
    ct state invalid counter drop
    ct state established,related accept
    meta l4proto tcp jump tcp_sanity
    ip protocol icmp icmp type echo-request limit rate over 20/second burst 40 packets counter drop
    ip6 nexthdr ipv6-icmp icmpv6 type echo-request limit rate over 20/second burst 40 packets counter drop
    meta l4proto { icmp, ipv6-icmp } accept
    jump subnet_rate_guard
    tcp dport { 25 } accept
    udp dport { 51820, 51822 } accept
    ip saddr @kt_witness_allow_v4 tcp dport 8090 accept
    ip6 saddr @kt_witness_allow_v6 tcp dport 8090 accept
    counter drop
  }

  chain cgnat_leak_guard {
    type filter hook output priority -10; policy accept;
    oifname != { "lo", "wg-mesh", "wg0" } ip daddr 100.64.0.0/10 counter drop
  }

  chain kt_witness_guard {
    type filter hook input priority -9; policy accept;
    meta l4proto != tcp return
    tcp dport != 8090 return
    iifname "lo" accept
    iifname "wg-mesh" accept
    ip saddr @kt_witness_allow_v4 accept
    ip6 saddr @kt_witness_allow_v6 accept
    counter drop
  }

  chain forward_guard {
    type filter hook forward priority -10; policy accept;
    # Anti-spam hard firewall: never forward outbound SMTP (TCP 25) from VPN clients
    # (mta-outbound originates mail on the host output hook, never via forward).
    iifname "wg*" tcp dport 25 counter drop
    iifname "wgt*" tcp dport 25 counter drop
    iifname "lo" return
    iifname "wg*" return
    iifname "wgt*" return
    iifname "gre*" return
    ct status dnat meta l4proto tcp ct original proto-dst 8090 ip saddr @kt_witness_allow_v4 return
    ct status dnat meta l4proto tcp ct original proto-dst 8090 ip6 saddr @kt_witness_allow_v6 return
    ct status dnat meta l4proto tcp ct original proto-dst 8090 counter drop
    ct status dnat meta l4proto tcp ct original proto-dst 25 jump subnet_rate_guard
  }
}
EOF
  chmod 0644 "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft"

  cat > "${ROOTFS}/usr/local/sbin/elektrine-mx-firewall-sets" <<'EOF'
#!/usr/bin/env bash
# Populates dynamic MX nftables allow/exempt sets strictly from sealed runtime config:
# - Authenticated WireGuard mesh peer endpoints (/etc/systemd/network/20-elektrine-wg-mesh.netdev)
# - Optional sealed KT_WITNESS_ALLOW_CIDRS and SMTP_RATE_EXEMPT_CIDRS env keys.
set -euo pipefail

command -v nft >/dev/null 2>&1 || exit 0
nft list table inet elektrine_guard >/dev/null 2>&1 || exit 0

v4_re='^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(/([0-9]|[12][0-9]|3[0-2]))?$'
v6_re='^[0-9A-Fa-f:]+(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$'

add_elem() {
  local set_v4="$1" set_v6="$2" raw="$3"
  local clean="${raw//[[:space:]]/}"
  clean="${clean#\"}" ; clean="${clean%\"}"
  clean="${clean#\'}" ; clean="${clean%\'}"
  [[ -n "$clean" ]] || return 0
  if [[ "$clean" =~ $v4_re ]]; then
    nft add element inet elektrine_guard "$set_v4" "{ ${clean} }" 2>/dev/null || true
  elif [[ "$clean" == *:* && "$clean" =~ $v6_re ]]; then
    nft add element inet elektrine_guard "$set_v6" "{ ${clean} }" 2>/dev/null || true
  fi
}

add_csv() {
  local set_v4="$1" set_v6="$2" csv="$3"
  local item=""
  local -a items=()
  IFS=',' read -ra items <<<"$csv"
  for item in ${items[@]+"${items[@]}"}; do
    add_elem "$set_v4" "$set_v6" "$item"
  done
}

# 1. Seed both sets with authenticated WireGuard mesh peer endpoint IPs.
wg_netdev="${ELEKTRINE_WG_NETDEV:-/etc/systemd/network/20-elektrine-wg-mesh.netdev}"
if [[ -f "$wg_netdev" && ! -L "$wg_netdev" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in
      Endpoint=*)
        ep="${line#Endpoint=}"
        ep="${ep//[[:space:]]/}"
        host=""
        if [[ "$ep" == "["*"]"* ]]; then
          host="${ep#\[}"
          host="${host%%\]*}"
        else
          host="${ep%:*}"
        fi
        add_elem kt_witness_allow_v4 kt_witness_allow_v6 "$host"
        add_elem smtp_exempt_v4 smtp_exempt_v6 "$host"
        ;;
    esac
  done < "$wg_netdev"
fi

# 2. Add optional explicit sealed CIDR overrides from mta.env / elektrine-kt-witness.env.
for envf in "${ELEKTRINE_MTA_ENV:-/opt/elektrine-mta/mta.env}" "${ELEKTRINE_KT_ENV:-/etc/elektrine-kt-witness.env}"; do
  [[ -f "$envf" && ! -L "$envf" ]] || continue
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in
      KT_WITNESS_ALLOW_CIDRS=*)
        add_csv kt_witness_allow_v4 kt_witness_allow_v6 "${line#KT_WITNESS_ALLOW_CIDRS=}"
        ;;
      SMTP_RATE_EXEMPT_CIDRS=*)
        add_csv smtp_exempt_v4 smtp_exempt_v6 "${line#SMTP_RATE_EXEMPT_CIDRS=}"
        ;;
    esac
  done < "$envf"
done
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-mx-firewall-sets"
elif [[ "$PROFILE" == "maid" ]]; then
  cat > "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft" <<'EOF'
# Elektrine Maid WireGuard exit-node public interface guard (universal sealed measured UKI).
table inet elektrine_guard {
  chain tcp_sanity {
    tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop
    tcp flags & (syn|fin|rst|psh|ack|urg) == (fin|syn|rst|psh|ack|urg) counter drop
    tcp flags & (syn|fin) == (syn|fin) counter drop
    tcp flags & (syn|rst) == (syn|rst) counter drop
    tcp flags != syn / fin,syn,rst,ack ct state new counter drop
  }

  chain public_input {
    type filter hook input priority -10; policy accept;
    iifname "lo" return
    iifname "wg*" return
    iifname "wgt*" return
    ct state invalid counter drop
    ct state established,related accept
    meta l4proto tcp jump tcp_sanity
    tcp dport 22 counter drop
    tcp dport 25 counter drop
    ip protocol icmp icmp type echo-request limit rate over 20/second burst 40 packets counter drop
    ip6 nexthdr ipv6-icmp icmpv6 type echo-request limit rate over 20/second burst 40 packets counter drop
    meta l4proto { icmp, ipv6-icmp } accept
    udp dport { 51820, 51822 } accept
    counter drop
  }

  chain cgnat_leak_guard {
    type filter hook output priority -10; policy accept;
    oifname != { "lo", "wg-mesh", "wg0" } ip daddr 100.64.0.0/10 counter drop
  }

  chain forward_guard {
    type filter hook forward priority -10; policy drop;
    ct state invalid counter drop
    ct state established,related accept
    tcp dport 25 counter drop
    iifname "wg*" accept
    iifname "wgt*" accept
    counter drop
  }
}
EOF
  chmod 0644 "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft"
fi

# Hardening drop-ins.
install -m 0644 "${REPO_SRC}/deploy/host/etc/sysctl.d/90-elektrine-security.conf" "${ROOTFS}/etc/sysctl.d/90-elektrine-security.conf"
install -m 0644 "${REPO_SRC}/deploy/infra/templates/sysctl-hardening-extra.conf" "${ROOTFS}/etc/sysctl.d/91-elektrine-hardening.conf"
cat > "${ROOTFS}/etc/sysctl.d/92-elektrine-uki.conf" <<'EOF'
net.ipv4.ip_nonlocal_bind = 1
net.ipv6.ip_nonlocal_bind = 1
kernel.kexec_load_disabled = 1
kernel.sysrq = 0
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 1048576 16777216
net.ipv4.tcp_wmem = 4096 1048576 16777216
net.ipv4.tcp_slow_start_after_idle = 0
EOF
if [[ "$PROFILE" == "mx" || "$PROFILE" == "maid" || "$PROFILE" == "node" ]]; then
  # Pre-enable IP forwarding at boot so maid-node keeps ProtectKernelTunables=yes
  # with read-only /proc/sys; nftables forward chain drops all non-VPN traffic.
  # Keep accept_ra=2 so DHCP/SLAAC-booted guests (especially dedicated node UKIs)
  # still learn IPv6 Router Advertisements and default gateways when forwarding=1.
  cat >> "${ROOTFS}/etc/sysctl.d/92-elektrine-uki.conf" <<'EOF'
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv6.conf.all.accept_ra = 2
net.ipv6.conf.default.accept_ra = 2
EOF
fi
chmod 0644 "${ROOTFS}/etc/sysctl.d/92-elektrine-uki.conf"

install -m 0644 "${REPO_SRC}/deploy/infra/templates/modprobe-blacklist.conf" "${ROOTFS}/etc/modprobe.d/90-elektrine-blacklist.conf"
cat > "${ROOTFS}/etc/modules-load.d/elektrine-vpn.conf" <<'EOF'
wireguard
nf_nat
nft_chain_nat
nft_masq
xt_MASQUERADE
xt_conntrack
sch_fq
tcp_bbr
EOF
chmod 0644 "${ROOTFS}/etc/modules-load.d/elektrine-vpn.conf"
install -m 0644 "${REPO_SRC}/deploy/infra/templates/no-coredump-systemd.conf" "${ROOTFS}/etc/systemd/coredump.conf.d/90-elektrine-no-coredump.conf"
install -m 0644 "${REPO_SRC}/deploy/infra/templates/no-coredump-limits.conf" "${ROOTFS}/etc/security/limits.d/90-elektrine-no-coredump.conf"
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\n' > "${ROOTFS}/etc/systemd/journald.conf.d/elektrine-maid-ram-only.conf"
# Local validating RAM-only Unbound resolver on 127.0.0.1:53 across all UKI profiles.
# Resolves directly from root hints with QNAME minimization and DNSSEC validation
# (RFC 5011 root trust-anchor tracking in RAM), with zero external public DNS resolvers.
if [[ ! -f "${ROOTFS}/usr/share/dns/root.hints" || ! -f "${ROOTFS}/usr/share/dns/root.key" ]]; then
  echo "ERROR: dns-root-data missing /usr/share/dns/root.{hints,key}" >&2
  exit 1
fi
if ! grep -q "38696" "${ROOTFS}/usr/share/dns/root.key"; then
  echo "ERROR: /usr/share/dns/root.key does not include ICANN KSK-2024 (38696)" >&2
  exit 1
fi
rm -rf "${ROOTFS}/etc/unbound/unbound.conf.d"
install -d -m 0755 "${ROOTFS}/etc/unbound"
cat > "${ROOTFS}/etc/unbound/unbound.conf" <<'EOF'
server:
    interface: 127.0.0.1
    port: 53
    do-ip4: yes
    do-ip6: yes
    do-udp: yes
    do-tcp: yes
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
    root-hints: "/usr/share/dns/root.hints"
    auto-trust-anchor-file: "/run/unbound/root.key"
    qname-minimisation: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    harden-referral-path: no
    use-caps-for-id: no
    edns-buffer-size: 1232
    prefetch: yes
    prefetch-key: yes
    serve-expired: no
    hide-identity: yes
    hide-version: yes
    verbosity: 0
    log-queries: no
    use-syslog: no
    pidfile: ""
    chroot: ""
    username: ""
    num-threads: 1
    msg-cache-size: 16m
    rrset-cache-size: 32m
remote-control:
    control-enable: no
EOF
chmod 0644 "${ROOTFS}/etc/unbound/unbound.conf"
cat > "${ROOTFS}/etc/systemd/system/unbound.service" <<'EOF'
[Unit]
Description=Elektrine Local Validating Unbound DNS Resolver (RAM-only)
After=network-online.target elektrine-nts-sync.service
Wants=network-online.target
Requires=elektrine-nts-sync.service
Before=nss-lookup.target
Wants=nss-lookup.target

[Service]
Type=simple
User=unbound
Group=unbound
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
RuntimeDirectory=unbound
RuntimeDirectoryMode=0750
ExecStartPre=+/usr/bin/install -m 0644 -o unbound -g unbound /usr/share/dns/root.key /run/unbound/root.key
ExecStart=/usr/sbin/unbound -d -p
Restart=always
RestartSec=2
LimitCORE=0
MemoryMax=128M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/run/unbound
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
PrivateDevices=true
DevicePolicy=closed
InaccessiblePaths=-/.uki -/opt/elektrine-monarch -/opt/elektrine-mta -/opt/elektrine/certs -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/var/lib/kt-witness -/etc/elektrine-kt-witness.env -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/elektrine -/run/caddy -/run/caddy-control -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${ROOTFS}/etc/systemd/system/unbound.service"
rm -f "${ROOTFS}/etc/resolv.conf"
cat > "${ROOTFS}/etc/resolv.conf" <<'EOF'
nameserver 127.0.0.1
options edns0 trust-ad
EOF
chmod 0644 "${ROOTFS}/etc/resolv.conf"

# Pin NTS server IPs in /etc/hosts so chrony can bootstrap NTS time sync even
# before DNSSEC/DoT is available or when a hypervisor boots with a skewed RTC.
cat >> "${ROOTFS}/etc/hosts" <<'EOF'

# Elektrine UKI NTS time-sync bootstrap peers (avoids DNSSEC/DoT clock deadlock at boot)
192.36.133.197 nts.netnod.se
2a01:3f7:2:60::9 nts.netnod.se
192.53.103.108 ptbtime1.ptb.de
2001:638:610:be01::108 ptbtime1.ptb.de
192.53.103.104 ptbtime2.ptb.de
2001:638:610:be01::104 ptbtime2.ptb.de
94.198.159.15 ntppool1.time.nl
2a00:d78:0:712:94:198:159:15 ntppool1.time.nl
EOF

# Authenticated Network Time Security (NTS) only; prevents a hostile hypervisor
# from skewing guest wall-clock time via KVM clock/RTC to bypass TLS expiry or
# forge KT witness cosignature timestamps. Client-only (port 0, cmdport 0), RAM-only.
install -d -m 0755 "${ROOTFS}/etc/chrony" "${ROOTFS}/etc/systemd/system/chrony.service.d"
cat > "${ROOTFS}/etc/chrony/chrony.conf" <<'EOF'
# Elektrine Measured Boot UKI: NTS-authenticated time sync only.
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
server ptbtime2.ptb.de iburst nts
server ntppool1.time.nl iburst nts
minsources 2
makestep 1.0 -1
rtcsync
driftfile /run/chrony/chrony.drift
ntsdumpdir /run/chrony
nocerttimecheck 1
bindcmdaddress /run/chrony/chronyd.sock
cmdport 0
port 0
EOF
chmod 0644 "${ROOTFS}/etc/chrony/chrony.conf"
cat > "${ROOTFS}/etc/systemd/system/chrony.service.d/10-elektrine-ram.conf" <<'EOF'
[Unit]
After=network-online.target
Wants=network-online.target

[Service]
RuntimeDirectory=chrony
RuntimeDirectoryMode=0750
LimitCORE=0
PrivateDevices=true
DevicePolicy=closed
EOF
chmod 0644 "${ROOTFS}/etc/systemd/system/chrony.service.d/10-elektrine-ram.conf"

cat > "${ROOTFS}/etc/systemd/system/elektrine-nts-sync.service" <<'EOF'
[Unit]
Description=Require NTS-authenticated chrony clock sync before security-critical daemons
After=network-online.target chrony.service
Wants=network-online.target
Requires=chrony.service

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=0
# Fail closed until chronyd authenticates >=2 NTS sources (waits indefinitely across transient WAN blips
# so a hostile hypervisor blocking NTS cannot start critical daemons on a forged virtual RTC).
ExecStart=/usr/bin/chronyc waitsync 0 0.5 0.0 1
LimitCORE=0
PrivateTmp=true
ProtectHome=true
PrivateDevices=true
DevicePolicy=closed

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${ROOTFS}/etc/systemd/system/elektrine-nts-sync.service"
ln -sf /etc/systemd/system/elektrine-nts-sync.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-nts-sync.service"

cat > "${ROOTFS}/etc/systemd/system/elektrine-nts-watchdog.service" <<'EOF'
[Unit]
Description=Periodic NTS clock-sync verification watchdog
After=elektrine-nts-sync.service chrony.service
Requires=chrony.service

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'chronyc tracking | grep -Eq "Leap status[[:space:]]*:[[:space:]]*Normal" || { echo "WARN: chrony NTS clock unsynced; attempting makestep" >&2; chronyc makestep || true; }'
LimitCORE=0
PrivateTmp=true
ProtectHome=true
PrivateDevices=true
DevicePolicy=closed
EOF
cat > "${ROOTFS}/etc/systemd/system/elektrine-nts-watchdog.timer" <<'EOF'
[Unit]
Description=Run NTS clock-sync watchdog every 10 minutes

[Timer]
OnBootSec=10m
OnUnitActiveSec=10m
RandomizedDelaySec=30s

[Install]
WantedBy=timers.target
EOF
chmod 0644 "${ROOTFS}/etc/systemd/system/elektrine-nts-watchdog.service" "${ROOTFS}/etc/systemd/system/elektrine-nts-watchdog.timer"
ln -sf /etc/systemd/system/elektrine-nts-watchdog.timer "${ROOTFS}/etc/systemd/system/timers.target.wants/elektrine-nts-watchdog.timer"

cat > "${ROOTFS}/etc/systemd/network/99-elektrine-dhcp.network" <<'EOF'
[Match]
Name=eth* en*

[Network]
DHCP=yes
IPv6AcceptRA=yes
KeepConfiguration=static

[DHCPv4]
UseDNS=no
UseRoutes=no
UseGateway=yes
UseHostname=no
UseNTP=no
UseDomains=no

[DHCPv6]
UseDNS=no
UseHostname=no
UseNTP=no
UseDomains=no

[IPv6AcceptRA]
UseDNS=no
UseDomains=no
UseRoutePrefix=no
EOF
chmod 0644 "${ROOTFS}/etc/systemd/network/99-elektrine-dhcp.network"
printf 'elektrine-%s\n' "$PROFILE" > "${ROOTFS}/etc/hostname"

# Common systemd units.
install -m 0644 "${REPO_SRC}/deploy/uki/scripts/elektrine-uki-mount-data.service" "${ROOTFS}/etc/systemd/system/elektrine-uki-mount-data.service"
if [[ "$UKI_REQUIRE_SMT_DISABLED" == "1" ]]; then
  install -d -m 0755 "${ROOTFS}/etc/systemd/system/elektrine-uki-mount-data.service.d"
  cat > "${ROOTFS}/etc/systemd/system/elektrine-uki-mount-data.service.d/10-require-smt-disabled.conf" <<'EOF'
[Service]
Environment=UKI_REQUIRE_SMT_DISABLED=1
EOF
  chmod 0644 "${ROOTFS}/etc/systemd/system/elektrine-uki-mount-data.service.d/10-require-smt-disabled.conf"
fi
if [[ "$UKI_REQUIRE_MIN_SEQ" == "1" ]]; then
  install -d -m 0755 "${ROOTFS}/etc/systemd/system/elektrine-uki-mount-data.service.d"
  cat > "${ROOTFS}/etc/systemd/system/elektrine-uki-mount-data.service.d/10-require-min-seq.conf" <<'EOF'
[Service]
Environment=UKI_REQUIRE_MIN_SEQ=1
EOF
  chmod 0644 "${ROOTFS}/etc/systemd/system/elektrine-uki-mount-data.service.d/10-require-min-seq.conf"
fi

cat > "${ROOTFS}/etc/modprobe.d/91-elektrine-no-untrusted-fs.conf" <<'EOF'
# Zero-ext4 Measured Boot UKI: block Ring-0 kernel mounting of untrusted host block/network filesystems.
install ext4 /bin/false
install isofs /bin/false
install udf /bin/false
install vfat /bin/false
install fat /bin/false
install msdos /bin/false
install exfat /bin/false
install ntfs3 /bin/false
install f2fs /bin/false
install jfs /bin/false
install erofs /bin/false
install bcachefs /bin/false
install btrfs /bin/false
install xfs /bin/false
install nilfs2 /bin/false
install reiserfs /bin/false
install minix /bin/false
install zonefs /bin/false
install hfs /bin/false
install hfsplus /bin/false
install cramfs /bin/false
install freevxfs /bin/false
install jffs2 /bin/false
install nfs /bin/false
install nfsv3 /bin/false
install nfsv4 /bin/false
install cifs /bin/false
install smb3 /bin/false
install ceph /bin/false
EOF
chmod 0644 "${ROOTFS}/etc/modprobe.d/91-elektrine-no-untrusted-fs.conf"

cat > "${ROOTFS}/etc/modprobe.d/92-elektrine-no-host-channels.conf" <<'EOF'
# Block unmeasured hypervisor-to-guest firmware/filesystem channels (QEMU fw_cfg, virtiofs, 9p, FUSE).
install qemu_fw_cfg /bin/false
install virtiofs /bin/false
install 9p /bin/false
install 9pnet /bin/false
install 9pnet_virtio /bin/false
install fuse /bin/false
install cuse /bin/false
EOF
chmod 0644 "${ROOTFS}/etc/modprobe.d/92-elektrine-no-host-channels.conf"
install -m 0644 "${REPO_SRC}/deploy/host/etc/systemd/system/elektrine-firewall.service" "${ROOTFS}/etc/systemd/system/elektrine-firewall.service"
install -d -m 0755 "${ROOTFS}/etc/systemd/system/elektrine-firewall.service.d"
if [[ "$PROFILE" == "mx" ]]; then
  cat > "${ROOTFS}/etc/systemd/system/elektrine-firewall.service.d/10-uki.conf" <<'EOF'
[Unit]
After=elektrine-uki-mount-data.service

[Service]
ExecStartPost=/usr/local/sbin/elektrine-mx-firewall-sets
ExecReload=/usr/local/sbin/elektrine-mx-firewall-sets
EOF
elif [[ "$PROFILE" == "edge" ]]; then
  cat > "${ROOTFS}/etc/systemd/system/elektrine-firewall.service.d/10-uki.conf" <<'EOF'
[Unit]
After=elektrine-uki-mount-data.service

[Service]
ExecStartPost=-/usr/local/sbin/elektrine-edge-masque-nft
ExecStartPost=-/usr/local/sbin/elektrine-edge-ingress-tunnel
ExecReload=-/usr/local/sbin/elektrine-edge-masque-nft
ExecReload=-/usr/local/sbin/elektrine-edge-ingress-tunnel
EOF
else
  cat > "${ROOTFS}/etc/systemd/system/elektrine-firewall.service.d/10-uki.conf" <<'EOF'
[Unit]
After=elektrine-uki-mount-data.service
EOF
fi
chmod 0644 "${ROOTFS}/etc/systemd/system/elektrine-firewall.service.d/10-uki.conf"
if [[ "$PROFILE" == "mx" || "$PROFILE" == "edge" || "$PROFILE" == "node" ]]; then
  install -d -m 0755 "${ROOTFS}/etc/udev/rules.d"
  cat > "${ROOTFS}/etc/udev/rules.d/90-elektrine-sev-guest.rules" <<'EOF'
KERNEL=="sev-guest", GROUP="elektrine", MODE="0660"
EOF
  chmod 0644 "${ROOTFS}/etc/udev/rules.d/90-elektrine-sev-guest.rules"
fi
install -m 0644 "${REPO_SRC}/scripts/maid/elektrine-maid-agent.service" "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service"

cat > "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service.d/10-condition.conf" <<'EOF'
[Unit]
ConditionPathExists=/etc/elektrine-maid-agent.env
After=elektrine-uki-mount-data.service elektrine-nts-sync.service unbound.service
Wants=unbound.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service

[Service]
Environment=RAM_ONLY=true
Environment=CREDENTIALS_FILE=/etc/elektrine-maid-credentials.env
EOF

ln -sf /etc/systemd/system/elektrine-uki-mount-data.service "${ROOTFS}/etc/systemd/system/sysinit.target.wants/elektrine-uki-mount-data.service"
ln -sf /etc/systemd/system/elektrine-firewall.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-firewall.service"
if [[ "$PROFILE" != "node" ]]; then
  ln -sf /etc/systemd/system/elektrine-maid-agent.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-maid-agent.service"
fi
chroot "$ROOTFS" systemctl enable \
  systemd-networkd.service \
  systemd-networkd-wait-online.service \
  chrony.service \
  unbound.service

if [[ "$PROFILE" == "mx" ]]; then
  # Match UID/GID 10001 used by mta-inbound, mta-outbound, and kt-witness.
  chroot "$ROOTFS" /usr/sbin/groupadd -g 10001 -r elektrine || true
  chroot "$ROOTFS" /usr/sbin/useradd -u 10001 -r -g elektrine -s /usr/sbin/nologin -d /nonexistent -M elektrine || true

  install -d -m 0755 \
    "${ROOTFS}/opt/elektrine-mta" \
    "${ROOTFS}/opt/elektrine-monarch"
  install -d -m 0750 -o 10001 -g 10001 \
    "${ROOTFS}/etc/elektrine/legacy-dkim" \
    "${ROOTFS}/var/lib/elektrine/dkim" \
    "${ROOTFS}/var/lib/kt-witness"

  # All executable binaries live strictly inside the read-only measured squashfs (/usr).
  install -m 0755 "$MTA_INBOUND_BIN" "${ROOTFS}/usr/local/bin/mta-inbound"
  install -m 0755 "$MTA_OUTBOUND_BIN" "${ROOTFS}/usr/local/bin/mta-outbound"
  install -m 0755 "$MONARCH_BIN" "${ROOTFS}/usr/local/bin/monarch"
  install -m 0755 "$KT_WITNESS_BIN" "${ROOTFS}/usr/local/bin/kt-witness"

  cat > "${ROOTFS}/etc/tmpfiles.d/elektrine-mta.conf" <<'EOF'
d /run/elektrine 0750 0 10001 -
d /run/elektrine/caddy 0750 0 10001 -
d /run/elektrine/tls 0750 0 10001 -
d /run/elektrine/mta-state 0750 10001 10001 -
d /var/lib/elektrine/dkim 0750 10001 10001 -
d /var/lib/kt-witness 0750 10001 10001 -
EOF
  chmod 0644 "${ROOTFS}/etc/tmpfiles.d/elektrine-mta.conf"

  cat > "${ROOTFS}/etc/systemd/system/elektrine-mta-outbound.service" <<'EOF'
[Unit]
Description=Elektrine MTA Outbound Daemon
ConditionPathExists=/opt/elektrine-mta/mta.env
After=network-online.target unbound.service systemd-sysctl.service systemd-tmpfiles-setup.service elektrine-uki-mount-data.service elektrine-nts-sync.service
Wants=network-online.target unbound.service systemd-sysctl.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=ELEKTRINE_DKIM_DIR=/var/lib/elektrine/dkim
Environment=ELEKTRINE_LEGACY_DKIM_DIRS=/etc/elektrine/legacy-dkim
Environment=ELEKTRINE_DKIM_SELECTOR=default
Environment=ELEKTRINE_FILTER_MODE=builtin
Environment=OUTBOUND_SEAL_KEY_ROTATE_SECS=3600
EnvironmentFile=/opt/elektrine-mta/mta.env
Environment=ELEKTRINE_DNS_SERVERS=127.0.0.1:53
Environment=ELEKTRINE_DNSSEC_VALIDATE=1
Environment=ELEKTRINE_HTTP_REQUIRE_HMAC=1
ExecStart=/usr/local/bin/mta-outbound
ExecStopPost=-+/usr/local/sbin/elektrine-seal-mta-state
Restart=always
RestartSec=2
CapabilityBoundingSet=CAP_IPC_LOCK CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID
LimitMEMLOCK=536870912
LimitCORE=0
MemoryMax=512M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/elektrine/dkim
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/urandom r
DeviceAllow=/dev/zero r
InaccessiblePaths=-/.uki -/opt/elektrine-monarch -/opt/elektrine/certs -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/elektrine/tls -/run/elektrine/mx-tls -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-mta-inbound.service" <<'EOF'
[Unit]
Description=Elektrine MTA Inbound Daemon
ConditionPathExists=/opt/elektrine-mta/mta.env
ConditionPathExists=/run/elektrine/mx-tls/fullchain.pem
After=network-online.target unbound.service systemd-tmpfiles-setup.service elektrine-uki-mount-data.service elektrine-mta-outbound.service elektrine-nts-sync.service
Wants=network-online.target unbound.service elektrine-mta-outbound.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=ELEKTRINE_SMTP_LISTEN_V4=0.0.0.0:25
Environment=ELEKTRINE_SMTP_LISTEN_V6=[::]:25
Environment=ELEKTRINE_OUTBOUND_HTTP_URL=http://127.0.0.1:18080
Environment=ELEKTRINE_TLS_CERT=/run/elektrine/mx-tls/fullchain.pem
Environment=ELEKTRINE_TLS_KEY=/run/elektrine/mx-tls/privkey.pem
Environment=ELEKTRINE_FILTER_MODE=builtin
Environment=ELEKTRINE_DNS_SERVERS=127.0.0.1:53
Environment=ELEKTRINE_KT_VERIFY_PUBKEY_HEX=be6ad5ffe17bea43d3d164ae927073a911de7106cdd1a978f8569fa8a7dcfbbe
Environment=ELEKTRINE_INBOUND_CONTROL_LISTEN=0.0.0.0:18085
Environment=ELEKTRINE_BAYES_STATE_PATH=/run/elektrine/mta-state/bayes.enc
Environment=ELEKTRINE_MX_TLS_SEAL_PATH=/run/elektrine/mta-state/mx-tls.enc
EnvironmentFile=/opt/elektrine-mta/mta.env
Environment=SPLIT_MX_RA_MODE=required
Environment=SPLIT_MX_ALLOW_SINGLE_BOX_FALLBACK=false
Environment=ELEKTRINE_REQUIRE_SECRETMEM=1
Environment=MALLOC_ARENA_MAX=2
Environment=MALLOC_MMAP_THRESHOLD_=131072
Environment=MALLOC_TRIM_THRESHOLD_=131072
ExecStart=/usr/local/bin/mta-inbound
ExecStopPost=-+/usr/local/sbin/elektrine-seal-mta-state
Restart=always
RestartSec=2
CapabilityBoundingSet=CAP_IPC_LOCK CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID
LimitMEMLOCK=1073741824
LimitCORE=0
MemoryMax=1024M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=-/var/lib/elektrine/mta-state -/run/elektrine/mta-state
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/urandom r
DeviceAllow=/dev/zero r
InaccessiblePaths=-/.uki -/opt/elektrine-monarch -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/elektrine/tls -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-monarch.service" <<'EOF'
[Unit]
Description=Elektrine Monarch RAM Oracle
ConditionPathExists=/opt/elektrine-monarch/monarch.env
After=network-online.target unbound.service systemd-sysctl.service elektrine-uki-mount-data.service elektrine-nts-sync.service
Wants=network-online.target unbound.service systemd-sysctl.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=elektrine
Group=elektrine
Environment=MONARCH_LOCAL_ADDR=127.0.0.1:18081
Environment=MALLOC_ARENA_MAX=2
Environment=MONARCH_FROST_KT_STATE_FILE=/var/lib/elektrine-monarch/kt_state.json
Environment=MONARCH_FROST_KT_WITNESS_STATE_FILE=/var/lib/elektrine-monarch/kt_witness_state.json
Environment=MONARCH_FROST_EDGE_CP_STATE_FILE=/var/lib/elektrine-monarch/edge_cp_state.json
EnvironmentFile=/opt/elektrine-monarch/monarch.env
EnvironmentFile=-/run/elektrine/monarch-anti-rollback.env
Environment=MONARCH_P256_RA_MODE=required
Environment=ELEKTRINE_ORACLE_ONLY=1
Environment=MONARCH_DISABLE_LOOPBACK_CONTROL=1
Environment=MONARCH_ADMIN_ALLOW_WG_MESH=1
Environment=ELEKTRINE_HTTP_REQUIRE_HMAC=1
ExecStart=/usr/local/bin/monarch daemon
ExecStopPost=-+/usr/local/sbin/elektrine-seal-monarch-state
Restart=always
RestartSec=3
StateDirectory=elektrine-monarch
StateDirectoryMode=0750
CapabilityBoundingSet=CAP_IPC_LOCK
AmbientCapabilities=CAP_IPC_LOCK
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
MemoryMax=256M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=-/var/lib/elektrine-monarch
PrivateTmp=true
ProtectHome=true
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/urandom r
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/opt/elektrine/certs -/var/lib/elektrine-node-apps -/run/caddy -/run/caddy-control -/run/elektrine/tls -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-kt-witness.service" <<'EOF'
[Unit]
Description=Elektrine Key Transparency Witness
ConditionPathExists=/etc/elektrine-kt-witness.env
After=network-online.target systemd-tmpfiles-setup.service elektrine-uki-mount-data.service elektrine-nts-sync.service
Wants=network-online.target
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=elektrine
Group=elektrine
Environment=KT_WITNESS_LISTEN=0.0.0.0:8090
Environment=KT_WITNESS_KEY_FILE=/var/lib/kt-witness/witness.key
Environment=KT_WITNESS_STATE_FILE=/var/lib/kt-witness/state.json
EnvironmentFile=/etc/elektrine-kt-witness.env
ExecStart=/usr/local/bin/kt-witness serve
ExecStopPost=-+/usr/local/sbin/elektrine-seal-kt-witness-state
Restart=always
RestartSec=3
CapabilityBoundingSet=CAP_IPC_LOCK
AmbientCapabilities=CAP_IPC_LOCK
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
MemoryMax=128M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/kt-witness
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/urandom r
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/opt/elektrine/certs -/run/caddy -/run/caddy-control -/run/elektrine/mx-tls -/run/elektrine/tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/var/lib/elektrine-node-apps -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-cert-sync.service" <<'EOF'
[Unit]
Description=Sync public TLS certificate chain for Elektrine MX
After=network-online.target elektrine-uki-mount-data.service elektrine-mta-inbound.service
Wants=network-online.target

[Service]
Type=oneshot
Environment=ELEKTRINE_PRIMARY_DOMAIN=elektrine.com
ExecStart=/usr/local/sbin/elektrine-cert-sync
PrivateTmp=true
ProtectHome=true
PrivateDevices=true
DevicePolicy=closed
ProtectKernelTunables=true
ProtectKernelModules=true
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/elektrine/tls
ProtectControlGroups=true
LockPersonality=true
RestrictSUIDSGID=true
EOF

  chmod 0644 \
    "${ROOTFS}/etc/systemd/system/elektrine-mta-outbound.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-mta-inbound.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-monarch.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-kt-witness.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-cert-sync.service"

  install -m 0644 "${REPO_SRC}/deploy/infra/templates/mx-cert-sync.timer" "${ROOTFS}/etc/systemd/system/elektrine-cert-sync.timer"

  for unit in \
    elektrine-mta-outbound.service \
    elektrine-mta-inbound.service \
    elektrine-monarch.service \
    elektrine-kt-witness.service; do
    ln -sf "/etc/systemd/system/${unit}" "${ROOTFS}/etc/systemd/system/multi-user.target.wants/${unit}"
  done

  ln -sf /etc/systemd/system/elektrine-cert-sync.timer "${ROOTFS}/etc/systemd/system/timers.target.wants/elektrine-cert-sync.timer"
elif [[ "$PROFILE" == "edge" || "$PROFILE" == "node" ]]; then
  chroot "$ROOTFS" /usr/sbin/groupadd -g 10001 -r elektrine || true
  chroot "$ROOTFS" /usr/sbin/useradd -u 10001 -r -g elektrine -s /usr/sbin/nologin -d /nonexistent -M elektrine || true

  install -d -m 0750 -o 0 -g 10001 "${ROOTFS}/etc/elektrine-edge"
  install -d -m 0750 "${ROOTFS}/opt/elektrine-monarch"
  install -d -m 0750 -o 10001 -g 10001 "${ROOTFS}/var/lib/kt-witness"
  install -d -m 0755 "${ROOTFS}/etc/caddy"
  install -m 0755 "$EDGE_BIN" "${ROOTFS}/usr/local/bin/elektrine-edge"
  install -m 0755 "$MONARCH_BIN" "${ROOTFS}/usr/local/bin/monarch"
  install -m 0755 "$KT_WITNESS_BIN" "${ROOTFS}/usr/local/bin/kt-witness"
  install -m 0755 "$CADDY_BIN" "${ROOTFS}/usr/bin/caddy"

  if [[ "$PROFILE" == "edge" ]]; then
    # Replace MX guard with confidential edge nftables policy (HTTP/HTTPS + optional L4 TCP forwards + WireGuard; no port 22, no unrestricted GRE).
    cat > "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft" <<'EOF'
# Elektrine Confidential Edge UKI public interface guard (universal sealed measured UKI).
table inet elektrine_guard {
  set tcp_fwd_meter_v4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1m; }
  set tcp_fwd_meter_v6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1m; }
  set masque_udp_ports { type inet_service; }

  chain tcp_sanity {
    tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop
    tcp flags & (syn|fin|rst|psh|ack|urg) == (fin|syn|rst|psh|ack|urg) counter drop
    tcp flags & (syn|fin) == (syn|fin) counter drop
    tcp flags & (syn|rst) == (syn|rst) counter drop
    tcp flags != syn / fin,syn,rst,ack ct state new counter drop
  }

  chain public_input {
    type filter hook input priority -10; policy accept;
    iifname "lo" return
    iifname "wg*" return
    iifname "wgt*" return
    ct state invalid counter drop
    ct state established,related accept
    meta l4proto tcp jump tcp_sanity
    ip protocol icmp icmp type echo-request limit rate over 20/second burst 40 packets counter drop
    ip6 nexthdr ipv6-icmp icmpv6 type echo-request limit rate over 20/second burst 40 packets counter drop
    meta l4proto { icmp, ipv6-icmp } accept
    # Kernel flood & connlimit meters for optional EDGE_TCP_FORWARDS ports (mail/chat/DoT/Git SSH).
    ip protocol tcp tcp dport { 465, 587, 853, 993, 995, 2222, 5222, 5269, 6697 } update @tcp_fwd_meter_v4 { ip saddr & 255.255.255.0 limit rate over 60/minute burst 90 packets } counter drop
    ip6 nexthdr tcp tcp dport { 465, 587, 853, 993, 995, 2222, 5222, 5269, 6697 } update @tcp_fwd_meter_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 60/minute burst 90 packets } counter drop
    tcp dport { 80, 443, 465, 587, 853, 993, 995, 2222, 5222, 5269, 6697 } accept
    udp dport { 443, 51820, 51822 } accept
    udp dport @masque_udp_ports accept
    counter drop
  }

  chain cgnat_leak_guard {
    type filter hook output priority -10; policy accept;
    oifname != { "lo", "wg-mesh", "wg0" } ip daddr 100.64.0.0/10 counter drop
  }

  chain forward_guard {
    type filter hook forward priority -10; policy drop;
    counter drop
  }
}
EOF
    chmod 0644 "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft"

    cat > "${ROOTFS}/etc/tmpfiles.d/elektrine-caddy.conf" <<'EOF'
d /run/caddy 0700 caddy caddy -
d /run/elektrine-edge 0750 elektrine elektrine -
d /run/elektrine-edge/certs 0750 elektrine elektrine -
d /var/lib/kt-witness 0750 elektrine elektrine -
EOF
    chmod 0644 "${ROOTFS}/etc/tmpfiles.d/elektrine-caddy.conf"
  fi

  if [[ "$PROFILE" == "edge" ]]; then
    cat > "${ROOTFS}/etc/caddy/Caddyfile" <<'EOF'
{
  admin off
  email {$EDGE_ACME_EMAIL:acme@elektrine.com}
  cert_issuer acme {
    dir https://acme.zerossl.com/v2/DV90
    email {$EDGE_ACME_EMAIL:acme@elektrine.com}
    dns elektrine
    propagation_delay 5s
    propagation_timeout 90s
  }
  cert_issuer acme {
    dir https://acme.zerossl.com/v2/DV90
    email {$EDGE_ACME_EMAIL:acme@elektrine.com}
    disable_tlsalpn_challenge
  }
  http_port 80
  https_port 18443
  storage file_system /run/caddy
  ech {$EDGE_ECH_PUBLIC_NAME:ech.elektrine.com}
  on_demand_tls {
    ask http://127.0.0.1:18082/_edge/tls/allow
  }
  auto_https disable_redirects
  servers {
    protocols h1 h2 h3
    max_header_size 256KiB
    timeouts {
      read_header 5s
      read_body 2m
      write 60s
      idle 60s
    }
  }
  log {
    output discard
  }
}

:80 {
  log {
    output discard
  }
  @valid_host header_regexp Host ^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::80)?$
  handle @valid_host {
    redir https://{host}{uri} 308
  }
  handle {
    respond 400
  }
}

https://:18443 {
  bind 127.0.0.1
  tls {
    on_demand
  }
  log {
    output discard
  }
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*
  respond @internal_edge 403
  header {
    Alt-Svc `h3=":443"; ma=86400`
    defer
  }
  encode zstd gzip
  reverse_proxy 127.0.0.1:18082 {
    header_up Host {host}
    header_up X-Forwarded-Proto https
    header_up X-Elektrine-Edge-Local-Port {remote_port}
    header_up X-Elektrine-Edge-Local-Proto {http.request.proto}
    header_up -X-Elektrine-Edge-Proxy
    header_up -X-Elektrine-Edge-Source
    header_up -X-Elektrine-Edge-Source-Auth
  }
}

# Root-rendered platform TLS and per-role Caddy snippets (never imported from unprivileged dirs).
import /run/elektrine/caddy/*.caddy
EOF
  else
    # Dedicated multi-role node base Caddyfile: omits platform ECH and static edge listeners
    # so mta_relay / kt_witness / monarch_oracle nodes start cleanly without edge_proxy.
    # elektrine-node-bootstrap populates /run/elektrine/caddy/*.caddy per enabled role.
    cat > "${ROOTFS}/etc/caddy/Caddyfile" <<'EOF'
{
  admin off
  email {$EDGE_ACME_EMAIL:acme@elektrine.com}
  http_port 80
  https_port 18443
  storage file_system /run/caddy
  on_demand_tls {
    ask http://127.0.0.1:18082/_edge/tls/allow
  }
  auto_https disable_redirects
  servers {
    protocols h1 h2 h3
    max_header_size 256KiB
    timeouts {
      read_header 5s
      read_body 2m
      write 60s
      idle 60s
    }
  }
  log {
    output discard
  }
}

import /run/elektrine/caddy/*.caddy
EOF
    # Dedicated node edge+ECH Caddyfile: immutable in measured rootfs and selected
    # via NODE_CADDY_CONFIG=/etc/caddy/Caddyfile.edge in /run/elektrine/caddy-acme.env
    # whenever edge_proxy + EDGE_SITE_TOKEN + NODE_HOSTNAME are active.
    cat > "${ROOTFS}/etc/caddy/Caddyfile.edge" <<'EOF'
{
  admin off
  acme_ca https://acme.zerossl.com/v2/DV90
  email {$EDGE_ACME_EMAIL:acme@elektrine.com}
  acme_dns elektrine
  http_port 80
  https_port 18443
  storage file_system /run/caddy
  ech {$EDGE_ECH_PUBLIC_NAME}
  on_demand_tls {
    ask http://127.0.0.1:18082/_edge/tls/allow
  }
  auto_https disable_redirects
  servers {
    protocols h1 h2 h3
    max_header_size 256KiB
    timeouts {
      read_header 5s
      read_body 2m
      write 60s
      idle 60s
    }
  }
  log {
    output discard
  }
}

import /run/elektrine/caddy/*.caddy
EOF
    chmod 0644 "${ROOTFS}/etc/caddy/Caddyfile.edge"
  fi
  chmod 0644 "${ROOTFS}/etc/caddy/Caddyfile"

  # Validate Caddyfile against the installed Caddy binary at build time.
  mkdir -p "${ROOTFS}/run/elektrine-edge/certs" "${ROOTFS}/run/elektrine/caddy"
  chroot "$ROOTFS" /usr/bin/caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
  if [[ "$PROFILE" == "node" ]]; then
    EDGE_ECH_PUBLIC_NAME=ech-validate.nodes.elektrine.net \
      chroot "$ROOTFS" /usr/bin/caddy validate --config /etc/caddy/Caddyfile.edge --adapter caddyfile
  fi
  rm -rf "${ROOTFS}/run/elektrine-edge" "${ROOTFS}/run/elektrine"

  cat > "${ROOTFS}/usr/local/sbin/elektrine-edge-acme-dns" <<'EOF'
#!/usr/bin/env bash
exec /usr/local/bin/uki-seal acme-dns "$@"
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-edge-acme-dns"

  cat > "${ROOTFS}/usr/local/sbin/elektrine-edge-ingress-tunnel" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
CONF="/etc/elektrine-edge/ingress.env"
[[ -f "$CONF" && ! -L "$CONF" ]] || exit 0

INGRESS_GRE_IFACE=""
INGRESS_LOCAL_PUBLIC_IP=""
INGRESS_REMOTE_PUBLIC_IP=""
INGRESS_GRE_MTU=""
INGRESS_FOU_PORT=""
INGRESS_WG_PORT=""
INGRESS_WG_PRIVATE_KEY=""
INGRESS_WG_PEER_PUBLIC_KEY=""
INGRESS_WG_PRESHARED_KEY=""
INGRESS_TUNNEL_CIDR=""
INGRESS_ROUTED_CIDR=""
INGRESS_PEER_TUNNEL_IP=""
INGRESS_LOCAL_TUNNEL_IP=""
INGRESS_TUNNEL_CIDR6=""
INGRESS_PEER_TUNNEL_IP6=""
INGRESS_LOCAL_TUNNEL_IP6=""
INGRESS_ORIGIN_WG_IP=""
while IFS= read -r line || [[ -n "$line" ]]; do
  line="${line%$'\r'}"
  case "$line" in
    INGRESS_GRE_IFACE=*|INGRESS_LOCAL_PUBLIC_IP=*|INGRESS_REMOTE_PUBLIC_IP=*|INGRESS_GRE_MTU=*|INGRESS_FOU_PORT=*|INGRESS_WG_PORT=*|INGRESS_WG_PRIVATE_KEY=*|INGRESS_WG_PEER_PUBLIC_KEY=*|INGRESS_WG_PRESHARED_KEY=*|INGRESS_TUNNEL_CIDR=*|INGRESS_ROUTED_CIDR=*|INGRESS_PEER_TUNNEL_IP=*|INGRESS_LOCAL_TUNNEL_IP=*|INGRESS_TUNNEL_CIDR6=*|INGRESS_PEER_TUNNEL_IP6=*|INGRESS_LOCAL_TUNNEL_IP6=*|INGRESS_ORIGIN_WG_IP=*)
      key="${line%%=*}"
      val="${line#*=}"
      val="${val#\"}" ; val="${val%\"}"
      val="${val#\'}" ; val="${val%\'}"
      case "$key" in
        INGRESS_GRE_IFACE) INGRESS_GRE_IFACE="$val" ;;
        INGRESS_LOCAL_PUBLIC_IP) INGRESS_LOCAL_PUBLIC_IP="$val" ;;
        INGRESS_REMOTE_PUBLIC_IP) INGRESS_REMOTE_PUBLIC_IP="$val" ;;
        INGRESS_GRE_MTU) INGRESS_GRE_MTU="$val" ;;
        INGRESS_FOU_PORT) INGRESS_FOU_PORT="$val" ;;
        INGRESS_WG_PORT) INGRESS_WG_PORT="$val" ;;
        INGRESS_WG_PRIVATE_KEY) INGRESS_WG_PRIVATE_KEY="$val" ;;
        INGRESS_WG_PEER_PUBLIC_KEY) INGRESS_WG_PEER_PUBLIC_KEY="$val" ;;
        INGRESS_WG_PRESHARED_KEY) INGRESS_WG_PRESHARED_KEY="$val" ;;
        INGRESS_TUNNEL_CIDR) INGRESS_TUNNEL_CIDR="$val" ;;
        INGRESS_ROUTED_CIDR) INGRESS_ROUTED_CIDR="$val" ;;
        INGRESS_PEER_TUNNEL_IP) INGRESS_PEER_TUNNEL_IP="$val" ;;
        INGRESS_LOCAL_TUNNEL_IP) INGRESS_LOCAL_TUNNEL_IP="$val" ;;
        INGRESS_TUNNEL_CIDR6) INGRESS_TUNNEL_CIDR6="$val" ;;
        INGRESS_PEER_TUNNEL_IP6) INGRESS_PEER_TUNNEL_IP6="$val" ;;
        INGRESS_LOCAL_TUNNEL_IP6) INGRESS_LOCAL_TUNNEL_IP6="$val" ;;
        INGRESS_ORIGIN_WG_IP) INGRESS_ORIGIN_WG_IP="$val" ;;
      esac
      ;;
  esac
done < "$CONF"

TUN_NAME="${INGRESS_GRE_IFACE:-gre-edge0}"
[[ "$TUN_NAME" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo "invalid INGRESS_GRE_IFACE" >&2; exit 1; }
USE_WG_TUNNEL=0
if [[ -n "${INGRESS_WG_PRIVATE_KEY:-}" ]]; then
  USE_WG_TUNNEL=1
  [[ "$TUN_NAME" != wg* && "$TUN_NAME" != wgt* ]] || { echo "ingress WireGuard interface must not match wg*/wgt*" >&2; exit 1; }
  [[ "${INGRESS_WG_PORT:-}" =~ ^[0-9]{4,5}$ ]] && (( INGRESS_WG_PORT >= 1024 && INGRESS_WG_PORT <= 65535 )) || { echo "invalid INGRESS_WG_PORT" >&2; exit 1; }
  wg_key_re='^[A-Za-z0-9+/]{43}=$'
  [[ "$INGRESS_WG_PRIVATE_KEY" =~ $wg_key_re ]] || { echo "invalid INGRESS_WG_PRIVATE_KEY" >&2; exit 1; }
  [[ "${INGRESS_WG_PEER_PUBLIC_KEY:-}" =~ $wg_key_re ]] || { echo "invalid INGRESS_WG_PEER_PUBLIC_KEY" >&2; exit 1; }
  if [[ -n "${INGRESS_WG_PRESHARED_KEY:-}" ]]; then
    [[ "$INGRESS_WG_PRESHARED_KEY" =~ $wg_key_re ]] || { echo "invalid INGRESS_WG_PRESHARED_KEY" >&2; exit 1; }
  fi
  DEFAULT_MTU="1420"
elif [[ -n "${INGRESS_FOU_PORT:-}" ]]; then
  [[ "$INGRESS_FOU_PORT" =~ ^[0-9]{4,5}$ ]] && (( INGRESS_FOU_PORT >= 1024 && INGRESS_FOU_PORT <= 65535 )) || { echo "invalid INGRESS_FOU_PORT" >&2; exit 1; }
  DEFAULT_MTU="1468"
else
  echo "WARN: ingress tunnel ${TUN_NAME} using unencrypted GRE; configure INGRESS_WG_PRIVATE_KEY + INGRESS_WG_PEER_PUBLIC_KEY for WireGuard encryption" >&2
  DEFAULT_MTU="1476"
fi
MTU="${INGRESS_GRE_MTU:-$DEFAULT_MTU}"
[[ "$MTU" =~ ^[0-9]{3,4}$ ]] && (( MTU >= 576 && MTU <= 9000 )) || { echo "invalid INGRESS_GRE_MTU" >&2; exit 1; }
ip_re='^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)$'
cidr_re='^([0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}|[0-9a-fA-F:]+/[0-9]{1,3})$'

if [[ -n "${INGRESS_LOCAL_PUBLIC_IP:-}" && -n "${INGRESS_REMOTE_PUBLIC_IP:-}" ]]; then
  [[ "$INGRESS_LOCAL_PUBLIC_IP" =~ $ip_re ]] || { echo "invalid INGRESS_LOCAL_PUBLIC_IP" >&2; exit 1; }
  [[ "$INGRESS_REMOTE_PUBLIC_IP" =~ $ip_re ]] || { echo "invalid INGRESS_REMOTE_PUBLIC_IP" >&2; exit 1; }
  if [[ "$USE_WG_TUNNEL" -eq 1 ]]; then
    if [[ "$INGRESS_REMOTE_PUBLIC_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
      if ! nft list chain inet elektrine_guard public_input 2>/dev/null | grep -Fq "ip saddr ${INGRESS_REMOTE_PUBLIC_IP} udp dport ${INGRESS_WG_PORT} accept"; then
        nft insert rule inet elektrine_guard public_input ip saddr "$INGRESS_REMOTE_PUBLIC_IP" udp dport "$INGRESS_WG_PORT" accept 2>/dev/null || true
      fi
      WG_ENDPOINT="${INGRESS_REMOTE_PUBLIC_IP}:${INGRESS_WG_PORT}"
    else
      if ! nft list chain inet elektrine_guard public_input 2>/dev/null | grep -Fq "ip6 saddr ${INGRESS_REMOTE_PUBLIC_IP} udp dport ${INGRESS_WG_PORT} accept"; then
        nft insert rule inet elektrine_guard public_input ip6 saddr "$INGRESS_REMOTE_PUBLIC_IP" udp dport "$INGRESS_WG_PORT" accept 2>/dev/null || true
      fi
      WG_ENDPOINT="[${INGRESS_REMOTE_PUBLIC_IP}]:${INGRESS_WG_PORT}"
    fi
    modprobe wireguard 2>/dev/null || true
    ip link del "$TUN_NAME" 2>/dev/null || true
    ip link add dev "$TUN_NAME" type wireguard
    wg_key_file="$(mktemp /run/elektrine-ig-key.XXXXXX)"
    wg_psk_file=""
    trap 'rm -f "${wg_key_file:-}" "${wg_psk_file:-}"' EXIT
    chmod 0600 "$wg_key_file"
    printf '%s\n' "$INGRESS_WG_PRIVATE_KEY" > "$wg_key_file"
    wg_args=(set "$TUN_NAME" listen-port "$INGRESS_WG_PORT" private-key "$wg_key_file" peer "$INGRESS_WG_PEER_PUBLIC_KEY" endpoint "$WG_ENDPOINT" allowed-ips "0.0.0.0/0,::/0" persistent-keepalive 25)
    if [[ -n "${INGRESS_WG_PRESHARED_KEY:-}" ]]; then
      wg_psk_file="$(mktemp /run/elektrine-ig-psk.XXXXXX)"
      chmod 0600 "$wg_psk_file"
      printf '%s\n' "$INGRESS_WG_PRESHARED_KEY" > "$wg_psk_file"
      wg_args+=(preshared-key "$wg_psk_file")
    fi
    wg "${wg_args[@]}"
    rm -f "$wg_key_file" "${wg_psk_file:-}"
  elif [[ -n "${INGRESS_FOU_PORT:-}" ]]; then
    [[ "$INGRESS_REMOTE_PUBLIC_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "INGRESS_FOU_PORT requires IPv4 INGRESS_REMOTE_PUBLIC_IP" >&2; exit 1; }
    if ! nft list chain inet elektrine_guard public_input 2>/dev/null | grep -Fq "ip saddr ${INGRESS_REMOTE_PUBLIC_IP} udp sport ${INGRESS_FOU_PORT} udp dport ${INGRESS_FOU_PORT} accept"; then
      nft insert rule inet elektrine_guard public_input ip saddr "$INGRESS_REMOTE_PUBLIC_IP" udp sport "$INGRESS_FOU_PORT" udp dport "$INGRESS_FOU_PORT" accept 2>/dev/null || true
    fi
    modprobe fou 2>/dev/null || true
    modprobe ip_gre 2>/dev/null || true
    ip link del "$TUN_NAME" 2>/dev/null || true
    ip fou del port "$INGRESS_FOU_PORT" 2>/dev/null || true
    ip fou add port "$INGRESS_FOU_PORT" ipproto 47
    ip link add name "$TUN_NAME" type gre local "$INGRESS_LOCAL_PUBLIC_IP" remote "$INGRESS_REMOTE_PUBLIC_IP" ttl 255 encap fou encap-sport "$INGRESS_FOU_PORT" encap-dport "$INGRESS_FOU_PORT" encap-csum
  else
    if [[ "$INGRESS_REMOTE_PUBLIC_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
      if ! nft list chain inet elektrine_guard public_input 2>/dev/null | grep -Fq "ip saddr ${INGRESS_REMOTE_PUBLIC_IP} ip protocol gre accept"; then
        nft insert rule inet elektrine_guard public_input ip saddr "$INGRESS_REMOTE_PUBLIC_IP" ip protocol gre accept 2>/dev/null || true
      fi
    elif [[ "$INGRESS_REMOTE_PUBLIC_IP" =~ ^[0-9a-fA-F:]+$ ]]; then
      if ! nft list chain inet elektrine_guard public_input 2>/dev/null | grep -Fq "ip6 saddr ${INGRESS_REMOTE_PUBLIC_IP} ip6 nexthdr gre accept"; then
        nft insert rule inet elektrine_guard public_input ip6 saddr "$INGRESS_REMOTE_PUBLIC_IP" ip6 nexthdr gre accept 2>/dev/null || true
      fi
    fi
    ip link del "$TUN_NAME" 2>/dev/null || true
    ip tunnel add "$TUN_NAME" mode gre local "$INGRESS_LOCAL_PUBLIC_IP" remote "$INGRESS_REMOTE_PUBLIC_IP" ttl 255
  fi
  ip link set "$TUN_NAME" mtu "$MTU" up
  if [[ -n "${INGRESS_TUNNEL_CIDR:-}" ]]; then
    [[ "$INGRESS_TUNNEL_CIDR" =~ $cidr_re ]] || { echo "invalid INGRESS_TUNNEL_CIDR" >&2; exit 1; }
    ip addr add "$INGRESS_TUNNEL_CIDR" dev "$TUN_NAME"
  fi
  # Optional routed protected public IP/prefix delivered over a private /30 GRE link.
  if [[ -n "${INGRESS_ROUTED_CIDR:-}" ]]; then
    [[ "$INGRESS_ROUTED_CIDR" =~ $cidr_re ]] || { echo "invalid INGRESS_ROUTED_CIDR" >&2; exit 1; }
    ip addr replace "$INGRESS_ROUTED_CIDR" dev "$TUN_NAME"
  fi
  if [[ -n "${INGRESS_PEER_TUNNEL_IP:-}" ]]; then
    [[ "$INGRESS_PEER_TUNNEL_IP" =~ $ip_re ]] || { echo "invalid INGRESS_PEER_TUNNEL_IP" >&2; exit 1; }
    if [[ "$USE_WG_TUNNEL" -eq 1 ]]; then
      ip route replace default dev "$TUN_NAME" table 200
    else
      ip route replace default via "$INGRESS_PEER_TUNNEL_IP" dev "$TUN_NAME" table 200
    fi
    if [[ -n "${INGRESS_LOCAL_TUNNEL_IP:-}" ]]; then
      [[ "$INGRESS_LOCAL_TUNNEL_IP" =~ $ip_re ]] || { echo "invalid INGRESS_LOCAL_TUNNEL_IP" >&2; exit 1; }
      ip rule add from "$INGRESS_LOCAL_TUNNEL_IP" table 200 priority 100 2>/dev/null || true
    fi
    if [[ -n "${INGRESS_ROUTED_CIDR:-}" ]]; then
      ip rule add from "$INGRESS_ROUTED_CIDR" table 200 priority 101 2>/dev/null || true
    fi
  fi
  # Optional dual-stack IPv6 inside the same ingress tunnel (preserves real visitor IPv6 addresses).
  if [[ -n "${INGRESS_TUNNEL_CIDR6:-}" ]]; then
    [[ "$INGRESS_TUNNEL_CIDR6" =~ $cidr_re ]] || { echo "invalid INGRESS_TUNNEL_CIDR6" >&2; exit 1; }
    sysctl -w "net.ipv6.conf.${TUN_NAME}.disable_ipv6=0" >/dev/null 2>&1 || true
    ip -6 addr replace "$INGRESS_TUNNEL_CIDR6" dev "$TUN_NAME" nodad
  fi
  if [[ -n "${INGRESS_PEER_TUNNEL_IP6:-}" ]]; then
    [[ "$INGRESS_PEER_TUNNEL_IP6" =~ $ip_re ]] || { echo "invalid INGRESS_PEER_TUNNEL_IP6" >&2; exit 1; }
    if [[ "$USE_WG_TUNNEL" -eq 1 ]]; then
      ip -6 route replace default dev "$TUN_NAME" table 200
    else
      ip -6 route replace default via "$INGRESS_PEER_TUNNEL_IP6" dev "$TUN_NAME" table 200
    fi
    if [[ -n "${INGRESS_LOCAL_TUNNEL_IP6:-}" ]]; then
      [[ "$INGRESS_LOCAL_TUNNEL_IP6" =~ $ip_re ]] || { echo "invalid INGRESS_LOCAL_TUNNEL_IP6" >&2; exit 1; }
      ip -6 rule add from "$INGRESS_LOCAL_TUNNEL_IP6" table 200 priority 100 2>/dev/null || true
    fi
  fi
  # Clamp TCP MSS on GRE egress so large PQ TLS handshakes avoid PMTUD blackholes on MTU 1476.
  MSS=$(( MTU - 40 ))
  MSS6=$(( MTU - 60 ))
  if (( MSS >= 536 && MSS <= 8960 )); then
    nft add chain inet elektrine_guard gre_mss_clamp '{ type filter hook output priority mangle; policy accept; }' 2>/dev/null || true
    nft flush chain inet elektrine_guard gre_mss_clamp 2>/dev/null || true
    nft add rule inet elektrine_guard gre_mss_clamp oifname "$TUN_NAME" meta nfproto ipv4 tcp flags syn tcp option maxseg size set "$MSS" 2>/dev/null || true
    if (( MSS6 >= 536 && MSS6 <= 8940 )); then
      nft add rule inet elektrine_guard gre_mss_clamp oifname "$TUN_NAME" meta nfproto ipv6 tcp flags syn tcp option maxseg size set "$MSS6" 2>/dev/null || true
    fi
  fi
fi

# Optional WireGuard mesh pin for origin.elektrine.com so edge UKIs talk to
# origin over wg-mesh without needing origin.elektrine.com in public DNS.
if [[ -n "${INGRESS_ORIGIN_WG_IP:-}" ]]; then
  wg_re='^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}$'
  [[ "$INGRESS_ORIGIN_WG_IP" =~ $wg_re ]] || { echo "invalid INGRESS_ORIGIN_WG_IP" >&2; exit 1; }
  tmp_hosts="$(mktemp /tmp/elektrine-hosts.XXXXXX)"
  grep -vE '[[:space:]]origin\.elektrine\.com([[:space:]]|$)' /etc/hosts > "$tmp_hosts" 2>/dev/null || true
  printf '%s origin.elektrine.com\n' "$INGRESS_ORIGIN_WG_IP" >> "$tmp_hosts"
  chmod 0644 "$tmp_hosts"
  mv -f "$tmp_hosts" /etc/hosts
fi
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-edge-ingress-tunnel"

  cat > "${ROOTFS}/etc/systemd/system/elektrine-edge-ingress.service" <<'EOF'
[Unit]
Description=Elektrine Confidential Edge Ingress Tunnel
ConditionPathExists=/etc/elektrine-edge/ingress.env
After=network-online.target elektrine-uki-mount-data.service elektrine-firewall.service
Wants=network-online.target
Requires=elektrine-uki-mount-data.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/elektrine-edge-ingress-tunnel

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/usr/local/sbin/elektrine-edge-masque-nft" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# Opens UDP 8444 (or configured EDGE_MASQUE_LISTEN_ADDR port) in nftables ONLY
# when MASQUE is explicitly enabled with auth token and allowed targets.
command -v nft >/dev/null 2>&1 || exit 0
nft list set inet elektrine_guard masque_udp_ports >/dev/null 2>&1 || exit 0
nft flush set inet elektrine_guard masque_udp_ports 2>/dev/null || true

has_token=0
has_targets=0
masque_port="8444"
for envf in /run/elektrine/role-env/edge.env /etc/elektrine-edge/env; do
  [[ -f "$envf" && ! -L "$envf" ]] || continue
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    case "$line" in
      EDGE_MASQUE_AUTH_TOKEN=*)
        val="${line#EDGE_MASQUE_AUTH_TOKEN=}"
        [[ -n "${val// /}" ]] && has_token=1
        ;;
      EDGE_MASQUE_ALLOWED_TARGETS=*)
        val="${line#EDGE_MASQUE_ALLOWED_TARGETS=}"
        [[ -n "${val// /}" ]] && has_targets=1
        ;;
      EDGE_MASQUE_LISTEN_ADDR=*)
        val="${line#EDGE_MASQUE_LISTEN_ADDR=}"
        port="${val##*:}"
        if [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )); then
          masque_port="$port"
        fi
        ;;
    esac
  done < "$envf"
done

if [[ "$has_token" -eq 1 && "$has_targets" -eq 1 ]]; then
  nft add element inet elektrine_guard masque_udp_ports "{ ${masque_port} }" 2>/dev/null || true
fi
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-edge-masque-nft"

  cat > "${ROOTFS}/etc/systemd/system/elektrine-edge.service" <<'EOF'
[Unit]
Description=Elektrine Confidential SEV-SNP Edge Daemon
After=network-online.target unbound.service systemd-tmpfiles-setup.service elektrine-uki-mount-data.service elektrine-nts-sync.service
Wants=network-online.target unbound.service caddy.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=elektrine
Group=elektrine
RuntimeDirectory=elektrine-edge
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
Environment=EDGE_LISTEN_ADDR=127.0.0.1:18082
Environment=EDGE_SNI_LISTEN_ADDR=[::]:443
Environment=EDGE_L7_TLS_BACKEND=127.0.0.1:18443
Environment=EDGE_MASQUE_LISTEN_ADDR=[::]:8444
Environment=EDGE_ECH_CONFIG_FILE=/run/elektrine-edge/ech-config-list.b64
EnvironmentFile=-/run/elektrine/role-env/edge.env
EnvironmentFile=-/etc/elektrine-edge/env
Environment=EDGE_MONARCH_RA_MODE=required
Environment=EDGE_PLATFORM_CERT_DIR=/run/elektrine-edge/certs
Environment=EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=c421487b8aa767c8f4513158953ded84f3dd83042ed47483f2372a83c1c3fa6a
Environment=EDGE_PRODUCTION=1
Environment=EDGE_REQUIRE_SIGNED_CONFIG=true
ExecStart=/usr/local/bin/elektrine-edge
Restart=always
RestartSec=3
# CAP_BPF and CAP_NET_ADMIN are granted only for optional startup XDP attach
# when EDGE_XDP_ENABLED=true; elektrine-edge drops both capabilities right
# after initialization before accepting public network traffic.
CapabilityBoundingSet=CAP_IPC_LOCK CAP_NET_BIND_SERVICE CAP_BPF CAP_NET_ADMIN
AmbientCapabilities=CAP_IPC_LOCK CAP_NET_BIND_SERVICE CAP_BPF CAP_NET_ADMIN
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
NoNewPrivileges=true
ProtectSystem=strict
ReadOnlyPaths=/
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/urandom r
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/opt/elektrine/certs -/run/caddy -/run/caddy-control -/run/elektrine/mx-tls -/run/elektrine/tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/var/lib/elektrine-node-apps -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF
  if [[ "$UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX" != "c421487b8aa767c8f4513158953ded84f3dd83042ed47483f2372a83c1c3fa6a" ]]; then
    sed -i "s|EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=c421487b8aa767c8f4513158953ded84f3dd83042ed47483f2372a83c1c3fa6a|EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=${UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX}|g" "${ROOTFS}/etc/systemd/system/elektrine-edge.service"
  fi

  install -d -m 0755 "${ROOTFS}/etc/systemd/system/caddy.service.d"
  cat > "${ROOTFS}/etc/systemd/system/caddy.service.d/10-elektrine-edge.conf" <<'EOF'
[Unit]
After=elektrine-uki-mount-data.service systemd-tmpfiles-setup.service elektrine-nts-sync.service unbound.service elektrine-firewall.service elektrine-edge-ingress.service elektrine-edge.service
Wants=unbound.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service

[Service]
SupplementaryGroups=elektrine
EnvironmentFile=-/run/elektrine/caddy-acme.env
Environment=HOME=/run/caddy
Environment=XDG_DATA_HOME=/run/caddy
Environment=XDG_CONFIG_HOME=/run/caddy
ProtectSystem=strict
ReadWritePaths=/run/caddy
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
PrivateDevices=true
DevicePolicy=closed
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/opt/elektrine/certs -/etc/elektrine/legacy-dkim -/var/lib/elektrine/dkim -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-edge/env -/etc/elektrine-edge/ingress.env -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/caddy-control -/run/elektrine/tls -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk
LimitNOFILE=65536
LimitCORE=0
Restart=on-failure
RestartSec=2s
StandardOutput=journal
StandardError=journal
EOF
  chmod 0644 "${ROOTFS}/etc/systemd/system/caddy.service.d/10-elektrine-edge.conf"
  if [[ "$PROFILE" == "edge" ]]; then
    cat > "${ROOTFS}/etc/systemd/system/caddy.service.d/20-edge-platform-tls.conf" <<'EOF'
[Service]
ExecStartPre=+/usr/bin/rm -rf /run/caddy/locks
ExecStartPre=+/usr/local/bin/uki-seal sync-edge-platform-tls --cert-dir /run/elektrine-edge/certs --env-file /etc/elektrine-edge/env --out-dir /run/elektrine/caddy
EOF
    chmod 0644 "${ROOTFS}/etc/systemd/system/caddy.service.d/20-edge-platform-tls.conf"
  else
    cat > "${ROOTFS}/etc/systemd/system/caddy.service.d/20-node-caddyfile.conf" <<'EOF'
[Service]
Environment=NODE_CADDY_CONFIG=/etc/caddy/Caddyfile
ExecStart=
ExecStart=/usr/bin/caddy run --environ --config ${NODE_CADDY_CONFIG} --adapter caddyfile
EOF
    chmod 0644 "${ROOTFS}/etc/systemd/system/caddy.service.d/20-node-caddyfile.conf"
  fi

  cat > "${ROOTFS}/etc/systemd/system/elektrine-edge-caddy-reload.path" <<'EOF'
[Unit]
Description=Watch synced platform wildcard cert artifacts for root-validated Caddy reload
After=systemd-tmpfiles-setup.service
Before=elektrine-edge.service

[Path]
PathChanged=/run/elektrine-edge/certs/platform-enclave.fullchain.pem
PathChanged=/run/elektrine-edge/certs/platform-tls.caddy

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/usr/local/sbin/elektrine-edge-sync-platform-tls" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out="$(/usr/local/bin/uki-seal sync-edge-platform-tls --cert-dir /run/elektrine-edge/certs --env-file /etc/elektrine-edge/env --out-dir /run/elektrine/caddy)"
if [[ "$out" == "changed=true" ]]; then
  /bin/systemctl restart caddy.service
fi
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-edge-sync-platform-tls"

  cat > "${ROOTFS}/usr/local/sbin/elektrine-edge-export-ech" <<'EOF'
#!/usr/bin/env bash
exec /usr/local/bin/uki-seal export-ech "$@"
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-edge-export-ech"

  cat > "${ROOTFS}/etc/systemd/system/elektrine-edge-export-ech.service" <<'EOF'
[Unit]
Description=Export Caddy RFC 9460 ECHConfigList for elektrine-edge heartbeat
After=caddy.service elektrine-edge.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/elektrine-edge-export-ech
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-edge-export-ech.timer" <<'EOF'
[Unit]
Description=Periodically sync Caddy ECHConfigList to elektrine-edge

[Timer]
OnBootSec=5s
OnUnitActiveSec=30s
AccuracySec=2s

[Install]
WantedBy=timers.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-edge-caddy-reload.service" <<'EOF'
[Unit]
Description=Render root-validated platform TLS Caddy snippet and restart Caddy
ConditionPathExists=/etc/elektrine-edge/env

[Service]
Type=oneshot
ProtectSystem=strict
ReadWritePaths=/run/elektrine/caddy /run/elektrine-edge
ExecStart=/usr/local/sbin/elektrine-edge-sync-platform-tls
ExecStartPost=-/usr/local/sbin/elektrine-edge-export-ech
EOF

  cat > "${ROOTFS}/usr/local/sbin/elektrine-edge-seal-caddy-cache" <<'EOF'
#!/usr/bin/env bash
# Persists /run/caddy (ACME cache) encrypted via AMD SEV-SNP uki-seal into the
# ELKRAW01 `caddy-cache` A/B vault so reboots never re-issue certs and zero
# plaintext private keys ever touch disk.
set -euo pipefail

[[ -x /usr/local/bin/uki-seal && -d /run/caddy && ! -L /run/caddy ]] || exit 0

caddy_uid="$(id -u caddy 2>/dev/null || echo 10001)"

stage_dir="$(mktemp -d /tmp/elektrine-caddy-stage.XXXXXX)"
trap 'rm -rf "$stage_dir" || true' EXIT

# Keep $stage_dir strictly 0700 root:root for its entire lifetime.
# Stage /run/caddy strictly via `uki-seal stage-tree`, which traverses every
# path component atomically with openat(..., O_DIRECTORY | O_NOFOLLOW) and
# verifies regular-file type, UID, and byte/file caps on each opened FD.
stage_meta="$(/usr/local/bin/uki-seal stage-tree \
  --src /run/caddy \
  --dst "${stage_dir}/run/caddy" \
  --require-uid "$caddy_uid" \
  --max-depth 8 \
  --max-file-bytes 4194304 \
  --max-total-bytes 11534336 \
  --max-files 512)" || exit 0
rm -rf "${stage_dir}/run/caddy/locks" 2>/dev/null || true
file_count="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^file_count=/){sub(/^file_count=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
digest="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^sha256=/){sub(/^sha256=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
[[ "${file_count:-0}" -gt 0 && -n "$digest" ]] || exit 0

# Export ONLY the public ACME leaf certificate (never any .key file) so
# unprivileged elektrine-edge can bind its in-RAM TLS SPKI into SEV-SNP
# REPORT_DATA v3 without accessing Caddy's private keys.
# Prefer the exact apex cert (elektrine.com.crt, newest mtime) over a wildcard
# cert because Caddy serves the exact-match cert for SNI=elektrine.com.
acme_leaf_src="$(find "${stage_dir}/run/caddy/certificates" -type f -name 'elektrine.com.crt' -printf '%T@ %p\n' 2>/dev/null | sort -rn | awk 'NR==1{print $2}' || true)"
if [[ -z "$acme_leaf_src" ]]; then
  acme_leaf_src="$(find "${stage_dir}/run/caddy/certificates" -type f -name 'wildcard_.elektrine.com.crt' -printf '%T@ %p\n' 2>/dev/null | sort -rn | awk 'NR==1{print $2}' || true)"
fi
if [[ -n "$acme_leaf_src" && -f "$acme_leaf_src" && ! -L "$acme_leaf_src" ]]; then
  /usr/local/bin/uki-seal export-acme-leaf --src "$acme_leaf_src" --out-dir /run/elektrine/edge-acme
fi

# On multi-role nodes running both Caddy (ACME) and mta_relay, promote Caddy's
# publicly trusted ACME certificate for ELEKTRINE_MX_HOSTNAME into
# /run/elektrine/mx-tls/ so SMTP STARTTLS on port 25 serves a real CA-signed
# cert instead of the ephemeral self-signed boot cert.
if [[ -f /run/elektrine/role-env/mta.env && ! -L /run/elektrine/role-env/mta.env ]]; then
  mx_host="$(awk -F= '$1=="ELEKTRINE_MX_HOSTNAME"{print $2; exit}' /run/elektrine/role-env/mta.env 2>/dev/null | tr -d "\"'[:space:]" || true)"
  if [[ -n "$mx_host" && "$mx_host" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]]; then
    mx_crt_src="$(find "${stage_dir}/run/caddy/certificates" -type f -name "${mx_host}.crt" -printf '%T@ %p\n' 2>/dev/null | sort -rn | awk 'NR==1{print $2}' || true)"
    mx_key_src="${mx_crt_src%.crt}.key"
    if [[ -n "$mx_crt_src" && -f "$mx_crt_src" && ! -L "$mx_crt_src" && -f "$mx_key_src" && ! -L "$mx_key_src" ]]; then
      new_mx_sha="$(sha256sum "$mx_crt_src" 2>/dev/null | awk '{print $1}' || true)"
      cur_mx_sha="$(sha256sum /run/elektrine/mx-tls/fullchain.pem 2>/dev/null | awk '{print $1}' || true)"
      if [[ -n "$new_mx_sha" && "$new_mx_sha" != "$cur_mx_sha" ]]; then
        install -d -m 0750 -o 0 -g 10001 /run/elektrine/mx-tls
        tmp_crt="$(mktemp /run/elektrine/mx-tls/.fullchain.tmp.XXXXXX)"
        tmp_key="$(mktemp /run/elektrine/mx-tls/.privkey.tmp.XXXXXX)"
        install -m 0640 -o 0 -g 10001 "$mx_crt_src" "$tmp_crt"
        install -m 0640 -o 0 -g 10001 "$mx_key_src" "$tmp_key"
        mv -f "$tmp_key" /run/elektrine/mx-tls/privkey.pem
        mv -f "$tmp_crt" /run/elektrine/mx-tls/fullchain.pem
        systemctl restart --no-block elektrine-mta-inbound.service 2>/dev/null || true
      fi
    fi
  fi
fi

status_file="/run/elektrine-uki-mount.status"
raw_vault_dev=""
if [[ -f "$status_file" ]]; then
  raw_vault_dev="$(awk -F= '$1=="raw_vault_dev"{print $2; exit}' "$status_file" 2>/dev/null || true)"
fi
[[ -c /dev/sev-guest && -n "$raw_vault_dev" && -b "$raw_vault_dev" ]] || exit 0

stamp="/run/elektrine/edge-caddy-cache.sha256"
if [[ -f "$stamp" && "$(cat "$stamp" 2>/dev/null || true)" == "$digest" ]]; then
  exit 0
fi

seal_args=(raw-seal --device "$raw_vault_dev" --domain caddy-cache --src-dir "$stage_dir" --seq-file /run/elektrine/caddy-cache.seq)
if [[ -f /etc/elektrine-edge/env && ! -L /etc/elektrine-edge/env ]]; then
  seal_args+=(--wrap-key-env /etc/elektrine-edge/env)
elif [[ -f /run/elektrine/node.env && ! -L /run/elektrine/node.env ]]; then
  seal_args+=(--wrap-key-env /run/elektrine/node.env)
fi
/usr/local/bin/uki-seal "${seal_args[@]}"
printf '%s\n' "$digest" > "$stamp"
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-edge-seal-caddy-cache"

  cat > "${ROOTFS}/etc/systemd/system/elektrine-edge-seal-caddy-cache.service" <<'EOF'
[Unit]
Description=Seal Caddy RAM ACME cache with AMD SEV-SNP uki-seal
After=caddy.service elektrine-uki-mount-data.service
Requires=elektrine-uki-mount-data.service

[Service]
Type=oneshot
ProtectSystem=strict
ReadWritePaths=/run/elektrine /dev
PrivateTmp=true
LimitCORE=0
ExecStart=/usr/local/sbin/elektrine-edge-seal-caddy-cache
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-edge-seal-caddy-cache.timer" <<'EOF'
[Unit]
Description=Periodically seal Caddy RAM ACME cache with SEV-SNP uki-seal

[Timer]
OnBootSec=90s
OnUnitActiveSec=15m
AccuracySec=1m

[Install]
WantedBy=timers.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-monarch.service" <<'EOF'
[Unit]
Description=Elektrine Monarch RAM Oracle
ConditionPathExists=/opt/elektrine-monarch/monarch.env
After=network-online.target unbound.service systemd-sysctl.service elektrine-uki-mount-data.service elektrine-nts-sync.service
Wants=network-online.target unbound.service systemd-sysctl.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=elektrine
Group=elektrine
Environment=MONARCH_LOCAL_ADDR=127.0.0.1:18081
Environment=MALLOC_ARENA_MAX=2
Environment=MONARCH_FROST_KT_STATE_FILE=/var/lib/elektrine-monarch/kt_state.json
Environment=MONARCH_FROST_KT_WITNESS_STATE_FILE=/var/lib/elektrine-monarch/kt_witness_state.json
Environment=MONARCH_FROST_EDGE_CP_STATE_FILE=/var/lib/elektrine-monarch/edge_cp_state.json
EnvironmentFile=/opt/elektrine-monarch/monarch.env
EnvironmentFile=-/run/elektrine/monarch-anti-rollback.env
Environment=MONARCH_P256_RA_MODE=required
Environment=ELEKTRINE_ORACLE_ONLY=1
Environment=MONARCH_DISABLE_LOOPBACK_CONTROL=1
Environment=MONARCH_ADMIN_ALLOW_WG_MESH=1
Environment=ELEKTRINE_HTTP_REQUIRE_HMAC=1
ExecStart=/usr/local/bin/monarch daemon
ExecStopPost=-+/usr/local/sbin/elektrine-seal-monarch-state
Restart=always
RestartSec=3
StateDirectory=elektrine-monarch
StateDirectoryMode=0750
CapabilityBoundingSet=CAP_IPC_LOCK
AmbientCapabilities=CAP_IPC_LOCK
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
MemoryMax=256M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=-/var/lib/elektrine-monarch
PrivateTmp=true
ProtectHome=true
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/urandom r
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/opt/elektrine/certs -/var/lib/elektrine-node-apps -/run/caddy -/run/caddy-control -/run/elektrine/tls -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-kt-witness.service" <<'EOF'
[Unit]
Description=Elektrine Key Transparency Witness (AMD SEV-SNP Measured Boot UKI)
ConditionPathExists=/etc/elektrine-kt-witness.env
After=network-online.target systemd-tmpfiles-setup.service elektrine-uki-mount-data.service elektrine-nts-sync.service
Wants=network-online.target
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=elektrine
Group=elektrine
Environment=KT_WITNESS_LISTEN=127.0.0.1:8090
Environment=KT_WITNESS_KEY_FILE=/var/lib/kt-witness/witness.key
Environment=KT_WITNESS_STATE_FILE=/var/lib/kt-witness/state.json
EnvironmentFile=/etc/elektrine-kt-witness.env
ExecStart=/usr/local/bin/kt-witness serve
ExecStopPost=-+/usr/local/sbin/elektrine-seal-kt-witness-state
Restart=always
RestartSec=3
CapabilityBoundingSet=CAP_IPC_LOCK
AmbientCapabilities=CAP_IPC_LOCK
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
MemoryMax=128M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/kt-witness
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/urandom r
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/opt/elektrine/certs -/run/caddy -/run/caddy-control -/run/elektrine/mx-tls -/run/elektrine/tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/var/lib/elektrine-node-apps -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF

  chmod 0644 \
    "${ROOTFS}/etc/systemd/system/elektrine-edge-ingress.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-edge.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-monarch.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-kt-witness.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-edge-caddy-reload.path" \
    "${ROOTFS}/etc/systemd/system/elektrine-edge-caddy-reload.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-edge-export-ech.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-edge-export-ech.timer" \
    "${ROOTFS}/etc/systemd/system/elektrine-edge-seal-caddy-cache.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-edge-seal-caddy-cache.timer"

  if [[ "$PROFILE" == "edge" ]]; then
    ln -sf /etc/systemd/system/elektrine-edge-ingress.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-edge-ingress.service"
    ln -sf /etc/systemd/system/elektrine-edge.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-edge.service"
    ln -sf /etc/systemd/system/elektrine-monarch.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-monarch.service"
    ln -sf /etc/systemd/system/elektrine-kt-witness.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-kt-witness.service"
    ln -sf /etc/systemd/system/elektrine-edge-caddy-reload.path "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-edge-caddy-reload.path"
    install -d -m 0755 "${ROOTFS}/etc/systemd/system/timers.target.wants"
    ln -sf /etc/systemd/system/elektrine-edge-export-ech.timer "${ROOTFS}/etc/systemd/system/timers.target.wants/elektrine-edge-export-ech.timer"
    ln -sf /etc/systemd/system/elektrine-edge-seal-caddy-cache.timer "${ROOTFS}/etc/systemd/system/timers.target.wants/elektrine-edge-seal-caddy-cache.timer"
    ln -sf /usr/lib/systemd/system/caddy.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/caddy.service" 2>/dev/null || true
  elif [[ "$PROFILE" == "node" ]]; then
    # Unified multi-role AMD SEV-SNP Dedicated Node UKI.
    # All role services remain disabled by default until elektrine-node-bootstrap.service
    # validates /run/elektrine/node.env and verifies the sealed role_mask_digest at boot.
    install -d -m 0755 \
      "${ROOTFS}/opt/elektrine-mta" \
      "${ROOTFS}/etc/elektrine-node" \
      "${ROOTFS}/etc/systemd/system/elektrine-kt-witness.service.d" \
      "${ROOTFS}/etc/systemd/system/elektrine-monarch.service.d"
    install -d -m 0750 -o 10001 -g 10001 \
      "${ROOTFS}/etc/elektrine/legacy-dkim" \
      "${ROOTFS}/var/lib/elektrine/dkim" \
      "${ROOTFS}/var/lib/elektrine-node-apps" \
      "${ROOTFS}/var/lib/elektrine-node-apps/arblarg" \
      "${ROOTFS}/var/lib/elektrine-node-apps/social-pds" \
      "${ROOTFS}/var/lib/elektrine-node-apps/mail-bridge"

    install -m 0755 "$MTA_INBOUND_BIN" "${ROOTFS}/usr/local/bin/mta-inbound"
    install -m 0755 "$MTA_OUTBOUND_BIN" "${ROOTFS}/usr/local/bin/mta-outbound"
    install -m 0755 "$DNS_MIRROR_BIN" "${ROOTFS}/usr/local/bin/elektrine-dns-mirror"
    install -m 0755 "$NODE_APPS_BIN" "${ROOTFS}/usr/local/bin/elektrine-node-apps"
    install -m 0755 "$ELEKTRINED_BIN" "${ROOTFS}/usr/local/bin/elektrined"
    install -m 0755 "${REPO_SRC}/deploy/uki/scripts/elektrine-node-bootstrap.sh" "${ROOTFS}/usr/local/sbin/elektrine-node-bootstrap"

    # Fail-closed pre-bootstrap nftables guard: drops unsolicited inbound, TCP 22,
    # and inbound/forwarded/outbound TCP 25 until elektrine-node-bootstrap.service
    # validates the sealed role mask and atomically applies /run/elektrine/nftables-node.conf.
    cat > "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft" <<'EOF'
# Elektrine Dedicated Node fail-closed pre-bootstrap guard (sealed measured UKI).
table inet elektrine_guard {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    ct state invalid counter drop
    ct state established,related accept
    tcp dport 22 counter drop
    tcp dport 25 counter drop
    meta l4proto { icmp, ipv6-icmp } accept
    counter drop
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state invalid counter drop
    ct state established,related accept
    tcp dport 25 counter drop
    counter drop
  }

  chain output {
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    ct state invalid counter drop
    # Prevent CGNAT mesh traffic leakage onto public interfaces.
    oifname != { "lo", "wg-mesh", "wg0" } ip daddr 100.64.0.0/10 counter drop
    # Allow local Unbound recursive DNS (UDP/TCP 53) and DNS-over-TLS (TCP 853).
    udp dport 53 accept
    tcp dport 53 accept
    tcp dport 853 accept
    tcp dport 25 counter drop
  }
}
EOF
    chmod 0644 "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft"

    cat > "${ROOTFS}/etc/tmpfiles.d/elektrine-node.conf" <<'EOF'
d /run/elektrine 0750 0 10001 -
d /run/elektrine/caddy 0750 0 10001 -
d /run/elektrine/caddy-control 0750 0 10001 -
d /run/elektrine/tls 0750 0 10001 -
d /run/elektrine/mta-state 0750 10001 10001 -
d /run/caddy 0700 caddy caddy -
d /run/caddy-control 0700 caddy caddy -
d /run/elektrine-edge 0750 elektrine elektrine -
d /run/elektrine-edge/certs 0750 elektrine elektrine -
d /var/lib/elektrine/dkim 0750 10001 10001 -
d /var/lib/kt-witness 0750 10001 10001 -
d /var/lib/elektrine-node-apps 0750 10001 10001 -
d /var/lib/elektrine-node-apps/arblarg 0750 10001 10001 -
d /var/lib/elektrine-node-apps/social-pds 0750 10001 10001 -
d /var/lib/elektrine-node-apps/mail-bridge 0750 10001 10001 -
EOF
    chmod 0644 "${ROOTFS}/etc/tmpfiles.d/elektrine-node.conf"

    # Dedicated origin TLS listener (:8443) for mta_relay / kt_witness /
    # monarch_oracle using the node's attested ephemeral self-signed certificate.
    # Runs as its own Caddy process so its self-signed cert never pollutes the
    # public ACME certificate cache used by caddy.service on :18443 (edge/ohttp).
    cat > "${ROOTFS}/etc/systemd/system/elektrine-node-control-tls.service" <<'EOF'
[Unit]
Description=Elektrine Dedicated Node Control TLS Proxy (:8443)
ConditionPathExists=/run/elektrine/caddy-control/node-8443.caddy
After=network-online.target systemd-tmpfiles-setup.service elektrine-uki-mount-data.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=caddy
Group=caddy
SupplementaryGroups=elektrine
ExecStart=/usr/bin/caddy run --config /run/elektrine/caddy-control/node-8443.caddy --adapter caddyfile
Environment=HOME=/run/caddy-control
Environment=XDG_DATA_HOME=/run/caddy-control
Environment=XDG_CONFIG_HOME=/run/caddy-control
ReadWritePaths=/run/caddy-control
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
PrivateTmp=true
ProtectHome=true
PrivateDevices=true
DevicePolicy=closed
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/opt/elektrine/certs -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/run/caddy -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk
MemoryMax=128M
LimitCORE=0
Restart=on-failure
RestartSec=2s
StandardOutput=journal
StandardError=journal
EOF
    chmod 0644 "${ROOTFS}/etc/systemd/system/elektrine-node-control-tls.service"

    # Disable Caddy so zero role daemons auto-start before elektrine-node-bootstrap.service
    # verifies the sealed role mask.
    rm -f "${ROOTFS}/etc/systemd/system/multi-user.target.wants/caddy.service"
    chroot "$ROOTFS" systemctl disable caddy.service 2>/dev/null || true

    cat > "${ROOTFS}/etc/systemd/system/elektrine-mta-outbound.service" <<'EOF'
[Unit]
Description=Elektrine MTA Outbound Daemon (Dedicated Node mta_relay role)
ConditionPathExists=/run/elektrine/node-role-mask.sha256
After=network-online.target unbound.service systemd-sysctl.service systemd-tmpfiles-setup.service elektrine-uki-mount-data.service elektrine-nts-sync.service
Wants=network-online.target unbound.service systemd-sysctl.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=ELEKTRINE_MX_ROLE=dedicated
Environment=ELEKTRINE_DKIM_DIR=/var/lib/elektrine/dkim
Environment=ELEKTRINE_LEGACY_DKIM_DIRS=/etc/elektrine/legacy-dkim
Environment=ELEKTRINE_DKIM_SELECTOR=default
Environment=ELEKTRINE_FILTER_MODE=builtin
EnvironmentFile=-/run/elektrine/role-env/mta.env
EnvironmentFile=-/opt/elektrine-mta/mta.env
Environment=ELEKTRINE_DNS_SERVERS=127.0.0.1:53
Environment=ELEKTRINE_DNSSEC_VALIDATE=1
Environment=ELEKTRINE_HTTP_REQUIRE_HMAC=1
ExecStart=/usr/local/bin/mta-outbound
ExecStopPost=-+/usr/local/sbin/elektrine-seal-mta-state
Restart=always
RestartSec=2
CapabilityBoundingSet=CAP_IPC_LOCK CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID
LimitMEMLOCK=536870912
LimitCORE=0
MemoryMax=512M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/elektrine/dkim
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/urandom r
DeviceAllow=/dev/zero r
InaccessiblePaths=-/.uki -/opt/elektrine-monarch -/opt/elektrine/certs -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/caddy -/run/caddy-control -/run/elektrine/tls -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-mta-inbound.service" <<'EOF'
[Unit]
Description=Elektrine MTA Inbound Daemon (Dedicated Node mta_relay role)
ConditionPathExists=/run/elektrine/node-role-mask.sha256
After=network-online.target unbound.service systemd-tmpfiles-setup.service elektrine-uki-mount-data.service elektrine-mta-outbound.service elektrine-nts-sync.service
Wants=network-online.target unbound.service elektrine-mta-outbound.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
StartLimitIntervalSec=0

[Service]
Type=simple
Environment=ELEKTRINE_MX_ROLE=dedicated
Environment=ELEKTRINE_SMTP_LISTEN_V4=0.0.0.0:25
Environment=ELEKTRINE_SMTP_LISTEN_V6=[::]:25
Environment=ELEKTRINE_OUTBOUND_HTTP_URL=http://127.0.0.1:18080
Environment=ELEKTRINE_FILTER_MODE=builtin
Environment=ELEKTRINE_DNS_SERVERS=127.0.0.1:53
Environment=ELEKTRINE_KT_VERIFY_PUBKEY_HEX=be6ad5ffe17bea43d3d164ae927073a911de7106cdd1a978f8569fa8a7dcfbbe
Environment=ELEKTRINE_BAYES_STATE_PATH=/run/elektrine/mta-state/bayes.enc
Environment=ELEKTRINE_MX_TLS_SEAL_PATH=/run/elektrine/mta-state/mx-tls.enc
EnvironmentFile=-/run/elektrine/role-env/mta.env
EnvironmentFile=-/opt/elektrine-mta/mta.env
Environment=ELEKTRINE_REQUIRE_SECRETMEM=1
Environment=MALLOC_ARENA_MAX=2
Environment=MALLOC_MMAP_THRESHOLD_=131072
Environment=MALLOC_TRIM_THRESHOLD_=131072
ExecStart=/usr/local/bin/mta-inbound
ExecStopPost=-+/usr/local/sbin/elektrine-seal-mta-state
Restart=always
RestartSec=2
CapabilityBoundingSet=CAP_IPC_LOCK CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID
LimitMEMLOCK=1073741824
LimitCORE=0
MemoryMax=1024M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=-/run/elektrine/mta-state
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictNamespaces=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/null rw
DeviceAllow=/dev/urandom r
DeviceAllow=/dev/zero r
InaccessiblePaths=-/.uki -/opt/elektrine-monarch -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/caddy -/run/caddy-control -/run/elektrine/tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk

[Install]
WantedBy=multi-user.target
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-kt-witness.service.d/20-node.conf" <<'EOF'
[Unit]
ConditionPathExists=
ConditionPathExists=/run/elektrine/node-role-mask.sha256

[Service]
Environment=KT_WITNESS_LISTEN=127.0.0.1:8090
EnvironmentFile=
EnvironmentFile=-/run/elektrine/role-env/kt-witness.env
EnvironmentFile=-/etc/elektrine-kt-witness.env
EOF

    rm -f "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service.d/10-condition.conf" \
          "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service.d/condition.conf"

    cat > "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service.d/20-node.conf" <<'EOF'
[Unit]
ConditionPathExists=
ConditionPathExists=/run/elektrine/node-role-mask.sha256
After=elektrine-uki-mount-data.service elektrine-nts-sync.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service

[Service]
EnvironmentFile=
EnvironmentFile=-/run/elektrine/role-env/maid.env
EnvironmentFile=-/etc/elektrine-maid-agent.env
Environment=RAM_ONLY=true
Environment=CREDENTIALS_FILE=/etc/elektrine-maid-credentials.env
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-monarch.service.d/20-node.conf" <<'EOF'
[Unit]
ConditionPathExists=
ConditionPathExists=/run/elektrine/node-role-mask.sha256

[Service]
Environment=MONARCH_DISABLE_LOOPBACK_CONTROL=1
EnvironmentFile=
EnvironmentFile=-/run/elektrine/role-env/monarch.env
EnvironmentFile=-/opt/elektrine-monarch/monarch.env
EnvironmentFile=-/run/elektrine/monarch-anti-rollback.env
Environment=MONARCH_P256_RA_MODE=required
EOF

    mkdir -p "${ROOTFS}/etc/systemd/system/elektrine-edge.service.d"
    cat > "${ROOTFS}/etc/systemd/system/elektrine-edge.service.d/20-node.conf" <<'EOF'
[Service]
# Dedicated/co-op node UKIs must never pull Elektrine's platform wildcard TLS key
# and do not attach XDP eBPF programs, so strip CAP_BPF and CAP_NET_ADMIN.
UnsetEnvironment=EDGE_PLATFORM_CERT_DIR
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_IPC_LOCK CAP_NET_BIND_SERVICE
AmbientCapabilities=
AmbientCapabilities=CAP_IPC_LOCK CAP_NET_BIND_SERVICE
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-dns-mirror.service" <<'EOF'
[Unit]
Description=Elektrine Grid Authoritative DNSSEC Mirror (RAM-only UKI)
ConditionPathExists=/run/elektrine/node-role-mask.sha256
After=network-online.target elektrine-nts-sync.service
Wants=network-online.target
Requires=elektrine-nts-sync.service

[Service]
Type=simple
User=10001
Group=10001
EnvironmentFile=-/run/elektrine/role-env/dns-mirror.env
Environment=DNS_MIRROR_ED25519_PUBKEY_HEX=c421487b8aa767c8f4513158953ded84f3dd83042ed47483f2372a83c1c3fa6a
Environment=DNS_MIRROR_PRODUCTION=1
ExecStart=/usr/local/bin/elektrine-dns-mirror
Restart=always
RestartSec=3s
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_IPC_LOCK
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_IPC_LOCK
NoNewPrivileges=true
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
MemoryMax=128M
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
PrivateDevices=true
DevicePolicy=closed
ProtectKernelTunables=true
ProtectKernelModules=true
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/opt/elektrine/certs -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/caddy -/run/caddy-control -/run/elektrine/tls -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk
ProtectControlGroups=true
RestrictNamespaces=true
LockPersonality=true
RestrictSUIDSGID=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes

[Install]
WantedBy=multi-user.target
EOF
    if [[ "$UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX" != "c421487b8aa767c8f4513158953ded84f3dd83042ed47483f2372a83c1c3fa6a" ]]; then
      sed -i "s|DNS_MIRROR_ED25519_PUBKEY_HEX=c421487b8aa767c8f4513158953ded84f3dd83042ed47483f2372a83c1c3fa6a|DNS_MIRROR_ED25519_PUBKEY_HEX=${UKI_EDGE_CONTROL_PLANE_PUBKEY_HEX}|g" "${ROOTFS}/etc/systemd/system/elektrine-dns-mirror.service"
    fi

    cat > "${ROOTFS}/etc/systemd/system/elektrine-arblarg-node.service" <<'EOF'
[Unit]
Description=Elektrine Sovereign Arblarg 1.0 Federation Node (Measured Boot UKI)
ConditionPathExists=/run/elektrine/node-role-mask.sha256
After=network-online.target elektrine-nts-sync.service
Wants=network-online.target
Requires=elektrine-nts-sync.service

[Service]
Type=simple
User=10001
Group=10001
EnvironmentFile=-/run/elektrine/role-env/arblarg.env
ExecStart=/usr/local/bin/elektrine-node-apps arblarg --listen 127.0.0.1:18410
Restart=always
RestartSec=3s
AmbientCapabilities=CAP_IPC_LOCK
CapabilityBoundingSet=CAP_IPC_LOCK
NoNewPrivileges=true
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
MemoryMax=512M
ReadWritePaths=/var/lib/elektrine-node-apps/arblarg
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
PrivateDevices=true
DevicePolicy=closed
ProtectKernelTunables=true
ProtectKernelModules=true
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/opt/elektrine/certs -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg /var/lib/elektrine-node-apps/social-pds /var/lib/elektrine-node-apps/mail-bridge -/run/caddy -/run/caddy-control -/run/elektrine/tls -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk
ProtectControlGroups=true
RestrictNamespaces=true
LockPersonality=true
RestrictSUIDSGID=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes

[Install]
WantedBy=multi-user.target
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-social-pds.service" <<'EOF'
[Unit]
Description=Elektrine Sovereign ActivityPub + ATProto PDS Node (Measured Boot UKI)
ConditionPathExists=/run/elektrine/node-role-mask.sha256
After=network-online.target elektrine-nts-sync.service
Wants=network-online.target
Requires=elektrine-nts-sync.service

[Service]
Type=simple
User=10001
Group=10001
EnvironmentFile=-/run/elektrine/role-env/social-pds.env
ExecStart=/usr/local/bin/elektrine-node-apps social-pds --listen 127.0.0.1:18420
Restart=always
RestartSec=3s
AmbientCapabilities=CAP_IPC_LOCK
CapabilityBoundingSet=CAP_IPC_LOCK
NoNewPrivileges=true
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
MemoryMax=512M
ReadWritePaths=/var/lib/elektrine-node-apps/social-pds
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
PrivateDevices=true
DevicePolicy=closed
ProtectKernelTunables=true
ProtectKernelModules=true
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/opt/elektrine/certs -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg /var/lib/elektrine-node-apps/arblarg /var/lib/elektrine-node-apps/mail-bridge -/run/caddy -/run/caddy-control -/run/elektrine/tls -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk
ProtectControlGroups=true
RestrictNamespaces=true
LockPersonality=true
RestrictSUIDSGID=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes

[Install]
WantedBy=multi-user.target
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-ap-relay.service" <<'EOF'
[Unit]
Description=Elektrine Grid Stateless ActivityPub Fetch Relay (RAM-only UKI)
ConditionPathExists=/run/elektrine/node-role-mask.sha256
After=network-online.target elektrine-nts-sync.service
Wants=network-online.target
Requires=elektrine-nts-sync.service

[Service]
Type=simple
User=10001
Group=10001
EnvironmentFile=-/run/elektrine/role-env/ap-relay.env
ExecStart=/usr/local/bin/elektrine-node-apps ap-relay --listen 127.0.0.1:18430
Restart=always
RestartSec=3s
AmbientCapabilities=CAP_IPC_LOCK
CapabilityBoundingSet=CAP_IPC_LOCK
NoNewPrivileges=true
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
MemoryMax=128M
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
PrivateDevices=true
DevicePolicy=closed
ProtectKernelTunables=true
ProtectKernelModules=true
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/opt/elektrine/certs -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg -/var/lib/elektrine-node-apps -/run/caddy -/run/caddy-control -/run/elektrine/tls -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk
ProtectControlGroups=true
RestrictNamespaces=true
LockPersonality=true
RestrictSUIDSGID=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes

[Install]
WantedBy=multi-user.target
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-mail-bridge.service" <<'EOF'
[Unit]
Description=Elektrine Personal SEV-SNP Mail/DAV Bridge (elektrined, WireGuard-only)
ConditionPathExists=/run/elektrine/node-role-mask.sha256
After=network-online.target elektrine-nts-sync.service elektrine-maid-agent.service
Wants=network-online.target
Requires=elektrine-nts-sync.service
StartLimitIntervalSec=0

[Service]
Type=simple
User=10001
Group=10001
EnvironmentFile=-/run/elektrine/role-env/mail-bridge.env
ExecStart=/usr/local/bin/elektrined --headless
Restart=always
RestartSec=3s
AmbientCapabilities=CAP_IPC_LOCK
CapabilityBoundingSet=CAP_IPC_LOCK
NoNewPrivileges=true
LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
MemoryMax=512M
ReadWritePaths=/var/lib/elektrine-node-apps/mail-bridge
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
DevicePolicy=closed
DeviceAllow=/dev/sev-guest rw
ProtectKernelTunables=true
ProtectKernelModules=true
InaccessiblePaths=-/.uki -/opt/elektrine-mta -/opt/elektrine-monarch -/opt/elektrine/certs -/etc/elektrine-kt-witness.env -/var/lib/kt-witness -/var/lib/elektrine/dkim -/etc/elektrine/legacy-dkim -/etc/elektrine-edge -/run/elektrine-edge -/etc/elektrine-maid-agent.env -/etc/elektrine-maid-credentials.env -/run/elektrine-maid -/var/lib/elektrine-maid -/etc/elektrine-node -/etc/wireguard -/run/elektrine-wg /var/lib/elektrine-node-apps/arblarg /var/lib/elektrine-node-apps/social-pds -/run/caddy -/run/caddy-control -/run/elektrine/tls -/run/elektrine/mx-tls -/run/elektrine/node.env -/run/elektrine/attest-ed25519.pem -/run/elektrine/role-env -/run/elektrine/caddy-acme.env -/bin/sh -/bin/dash -/bin/bash -/usr/bin/sh -/usr/bin/dash -/usr/bin/bash -/usr/bin/perl -/usr/bin/awk -/usr/bin/mawk
ProtectControlGroups=true
RestrictNamespaces=true
LockPersonality=true
RestrictSUIDSGID=true
ProtectProc=invisible
ProcSubset=pid
PrivateIPC=yes

[Install]
WantedBy=multi-user.target
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-node-bootstrap.service" <<'EOF'
[Unit]
Description=Elektrine Dedicated Node Role-Mask Verifier, Firewall, and SEV-SNP Attestor
After=network-online.target systemd-tmpfiles-setup.service elektrine-uki-mount-data.service elektrine-firewall.service elektrine-nts-sync.service unbound.service
Wants=network-online.target unbound.service
Requires=elektrine-nts-sync.service
Requires=elektrine-uki-mount-data.service
Before=elektrine-uki-boot-status.service
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=oneshot
RemainAfterExit=yes
Restart=on-failure
RestartSec=15s
StandardOutput=journal
StandardError=journal
ExecStart=/usr/local/sbin/elektrine-node-bootstrap bootstrap
LimitCORE=0
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-node-heartbeat.service" <<'EOF'
[Unit]
Description=Elektrine Dedicated Node Periodic Heartbeat Reporter
ConditionPathExists=/run/elektrine/node-role-mask.sha256
After=network-online.target elektrine-node-bootstrap.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/elektrine-node-bootstrap heartbeat
LimitCORE=0
PrivateTmp=true
ProtectHome=true
EOF

    cat > "${ROOTFS}/etc/systemd/system/elektrine-node-heartbeat.timer" <<'EOF'
[Unit]
Description=Periodically report Elektrine Dedicated Node heartbeat

[Timer]
OnBootSec=60s
OnUnitActiveSec=60s
AccuracySec=5s

[Install]
WantedBy=timers.target
EOF

    chmod 0644 \
      "${ROOTFS}/etc/systemd/system/elektrine-mta-outbound.service" \
      "${ROOTFS}/etc/systemd/system/elektrine-mta-inbound.service" \
      "${ROOTFS}/etc/systemd/system/elektrine-kt-witness.service.d/20-node.conf" \
      "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service.d/20-node.conf" \
      "${ROOTFS}/etc/systemd/system/elektrine-monarch.service.d/20-node.conf" \
      "${ROOTFS}/etc/systemd/system/elektrine-edge.service.d/20-node.conf" \
      "${ROOTFS}/etc/systemd/system/elektrine-dns-mirror.service" \
      "${ROOTFS}/etc/systemd/system/elektrine-arblarg-node.service" \
      "${ROOTFS}/etc/systemd/system/elektrine-social-pds.service" \
      "${ROOTFS}/etc/systemd/system/elektrine-ap-relay.service" \
      "${ROOTFS}/etc/systemd/system/elektrine-mail-bridge.service" \
      "${ROOTFS}/etc/systemd/system/elektrine-node-bootstrap.service" \
      "${ROOTFS}/etc/systemd/system/elektrine-node-heartbeat.service" \
      "${ROOTFS}/etc/systemd/system/elektrine-node-heartbeat.timer"

    # Enable ONLY elektrine-node-bootstrap.service; all role units stay disabled until
    # elektrine-node-bootstrap validates the sealed role mask and activates enabled roles.
    ln -sf /etc/systemd/system/elektrine-node-bootstrap.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-node-bootstrap.service"
  fi
fi

if [[ "$PROFILE" == "mx" || "$PROFILE" == "edge" || "$PROFILE" == "node" ]]; then
  cat > "${ROOTFS}/usr/local/sbin/elektrine-seal-kt-witness-state" <<'EOF'
#!/usr/bin/env bash
# Persists /var/lib/kt-witness/state.json encrypted via AMD SEV-SNP uki-seal
# (domain-separated `kt-witness-state`) into the ELKRAW01 A/B vault so KT
# witness tree-head state survives UKI reboots without split-view amnesia and
# zero plaintext state touches disk.
set -euo pipefail

[[ -c /dev/sev-guest && -x /usr/local/bin/uki-seal && ! -L /var/lib/kt-witness && ! -L /var/lib/kt-witness/state.json && -f /var/lib/kt-witness/state.json ]] || exit 0

status_file="/run/elektrine-uki-mount.status"
raw_vault_dev=""
if [[ -f "$status_file" ]]; then
  raw_vault_dev="$(awk -F= '$1=="raw_vault_dev"{print $2; exit}' "$status_file" 2>/dev/null || true)"
fi
[[ -n "$raw_vault_dev" && -b "$raw_vault_dev" ]] || exit 0

stage_dir="$(mktemp -d /tmp/elektrine-kt-stage.XXXXXX)"
trap 'rm -rf "$stage_dir" || true' EXIT

# Keep $stage_dir strictly 0700 root:root for its entire lifetime.
# Stage `/var/lib/kt-witness/state.json` strictly via `uki-seal stage-tree`,
# which traverses every path component atomically with openat(..., O_NOFOLLOW)
# and verifies regular-file type, UID 10001, and byte cap on the opened FD.
stage_meta="$(/usr/local/bin/uki-seal stage-tree \
  --src /var/lib/kt-witness \
  --dst "${stage_dir}/var/lib/kt-witness" \
  --only-file state.json \
  --require-uid 10001 \
  --max-depth 1 \
  --max-file-bytes 11534336 \
  --max-total-bytes 11534336 \
  --max-files 1)" || exit 0
file_count="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^file_count=/){sub(/^file_count=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
total_bytes="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^total_bytes=/){sub(/^total_bytes=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
digest="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^sha256=/){sub(/^sha256=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
[[ "${file_count:-0}" -eq 1 && "${total_bytes:-0}" -gt 0 && -n "$digest" ]] || exit 0

stamp="/run/elektrine-kt-witness-state.sha256"
if [[ -f "$stamp" && "$(cat "$stamp" 2>/dev/null || true)" == "$digest" ]]; then
  exit 0
fi

kt_seal_args=(raw-seal --device "$raw_vault_dev" --domain kt-witness-state --src-dir "$stage_dir" --seq-file /run/elektrine/kt-witness-state.seq)
if [[ -f /etc/elektrine-kt-witness.env && ! -L /etc/elektrine-kt-witness.env ]]; then
  kt_seal_args+=(--wrap-key-env /etc/elektrine-kt-witness.env)
elif [[ -f /run/elektrine/role-env/kt-witness.env && ! -L /run/elektrine/role-env/kt-witness.env ]]; then
  kt_seal_args+=(--wrap-key-env /run/elektrine/role-env/kt-witness.env)
fi
/usr/local/bin/uki-seal "${kt_seal_args[@]}"
printf '%s\n' "$digest" > "$stamp"
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-seal-kt-witness-state"

  cat > "${ROOTFS}/etc/systemd/system/elektrine-seal-kt-witness-state.service" <<'EOF'
[Unit]
Description=Seal KT witness state.json with AMD SEV-SNP uki-seal
After=elektrine-kt-witness.service elektrine-uki-mount-data.service
Requires=elektrine-uki-mount-data.service

[Service]
Type=oneshot
PrivateTmp=true
LimitCORE=0
ExecStart=/usr/local/sbin/elektrine-seal-kt-witness-state
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-seal-kt-witness-state.timer" <<'EOF'
[Unit]
Description=Periodically seal KT witness state.json with AMD SEV-SNP uki-seal

[Timer]
OnBootSec=2m
OnUnitActiveSec=5m
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF

  chmod 0644 \
    "${ROOTFS}/etc/systemd/system/elektrine-seal-kt-witness-state.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-seal-kt-witness-state.timer"

  if [[ "$PROFILE" == "mx" || "$PROFILE" == "edge" ]]; then
    install -d -m 0755 "${ROOTFS}/etc/systemd/system/timers.target.wants"
    ln -sf /etc/systemd/system/elektrine-seal-kt-witness-state.timer "${ROOTFS}/etc/systemd/system/timers.target.wants/elektrine-seal-kt-witness-state.timer"
  fi

  cat > "${ROOTFS}/usr/local/sbin/elektrine-seal-monarch-state" <<'EOF'
#!/usr/bin/env bash
# Persists /var/lib/elektrine-monarch encrypted via AMD SEV-SNP uki-seal
# (domain-separated `monarch-state`) into the ELKRAW01 A/B vault so Monarch
# KT/edge_cp/witness anti-rollback state survives UKI reboots with zero
# plaintext state on disk.
set -euo pipefail

[[ -c /dev/sev-guest && -x /usr/local/bin/uki-seal && -d /var/lib/elektrine-monarch && ! -L /var/lib/elektrine-monarch ]] || exit 0

status_file="/run/elektrine-uki-mount.status"
raw_vault_dev=""
if [[ -f "$status_file" ]]; then
  raw_vault_dev="$(awk -F= '$1=="raw_vault_dev"{print $2; exit}' "$status_file" 2>/dev/null || true)"
fi
[[ -n "$raw_vault_dev" && -b "$raw_vault_dev" ]] || exit 0

stage_dir="$(mktemp -d /tmp/elektrine-monarch-stage.XXXXXX)"
trap 'rm -rf "$stage_dir" || true' EXIT

stage_meta="$(/usr/local/bin/uki-seal stage-tree \
  --src /var/lib/elektrine-monarch \
  --dst "${stage_dir}/var/lib/elektrine-monarch" \
  --require-uid 10001 \
  --max-depth 2 \
  --max-file-bytes 4194304 \
  --max-total-bytes 11534336 \
  --max-files 32)" || exit 0
file_count="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^file_count=/){sub(/^file_count=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
total_bytes="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^total_bytes=/){sub(/^total_bytes=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
digest="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^sha256=/){sub(/^sha256=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
[[ "${file_count:-0}" -ge 1 && "${total_bytes:-0}" -gt 0 && -n "$digest" ]] || exit 0

stamp="/run/elektrine-monarch-state.sha256"
if [[ -f "$stamp" && "$(cat "$stamp" 2>/dev/null || true)" == "$digest" ]]; then
  exit 0
fi

monarch_seal_args=(raw-seal --device "$raw_vault_dev" --domain monarch-state --src-dir "$stage_dir" --seq-file /run/elektrine/monarch-state.seq)
if [[ -f /opt/elektrine-monarch/monarch.env && ! -L /opt/elektrine-monarch/monarch.env ]]; then
  monarch_seal_args+=(--wrap-key-env /opt/elektrine-monarch/monarch.env)
elif [[ -f /run/elektrine/role-env/monarch.env && ! -L /run/elektrine/role-env/monarch.env ]]; then
  monarch_seal_args+=(--wrap-key-env /run/elektrine/role-env/monarch.env)
fi
/usr/local/bin/uki-seal "${monarch_seal_args[@]}"
printf '%s\n' "$digest" > "$stamp"
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-seal-monarch-state"

  cat > "${ROOTFS}/etc/systemd/system/elektrine-seal-monarch-state.service" <<'EOF'
[Unit]
Description=Seal Monarch anti-rollback state with AMD SEV-SNP uki-seal
After=elektrine-monarch.service elektrine-uki-mount-data.service
Requires=elektrine-uki-mount-data.service

[Service]
Type=oneshot
PrivateTmp=true
LimitCORE=0
ExecStart=/usr/local/sbin/elektrine-seal-monarch-state
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-seal-monarch-state.timer" <<'EOF'
[Unit]
Description=Periodically seal Monarch anti-rollback state with AMD SEV-SNP uki-seal

[Timer]
OnBootSec=2m
OnUnitActiveSec=5m
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF

  chmod 0644 \
    "${ROOTFS}/etc/systemd/system/elektrine-seal-monarch-state.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-seal-monarch-state.timer"

  if [[ "$PROFILE" == "mx" || "$PROFILE" == "edge" ]]; then
    install -d -m 0755 "${ROOTFS}/etc/systemd/system/timers.target.wants"
    ln -sf /etc/systemd/system/elektrine-seal-monarch-state.timer "${ROOTFS}/etc/systemd/system/timers.target.wants/elektrine-seal-monarch-state.timer"
  fi
fi

if [[ "$PROFILE" == "mx" || "$PROFILE" == "node" ]]; then
  cat > "${ROOTFS}/usr/local/sbin/elektrine-seal-mta-state" <<'EOF'
#!/usr/bin/env bash
# Root-owned helper that hardware-seals MTA runtime state (/run/elektrine/mta-state
# for bayes.enc + mx-tls.enc, and /var/lib/elektrine/dkim for enclave/synced DKIM keys)
# into the ELKRAW01 `mta-state` A/B vault via AMD SEV-SNP uki-seal.
set -euo pipefail

[[ -c /dev/sev-guest && -x /usr/local/bin/uki-seal ]] || exit 0

status_file="/run/elektrine-uki-mount.status"
raw_vault_dev=""
if [[ -f "$status_file" ]]; then
  raw_vault_dev="$(awk -F= '$1=="raw_vault_dev"{print $2; exit}' "$status_file" 2>/dev/null || true)"
fi
[[ -n "$raw_vault_dev" && -b "$raw_vault_dev" ]] || exit 0

stage_dir="$(mktemp -d /tmp/elektrine-mta-state-stage.XXXXXX)"
trap 'rm -rf "$stage_dir" || true' EXIT

total_staged=0
combined_digests=""

if [[ -d /run/elektrine/mta-state && ! -L /run/elektrine/mta-state ]]; then
  meta="$(/usr/local/bin/uki-seal stage-tree \
    --src /run/elektrine/mta-state \
    --dst "${stage_dir}/run/elektrine/mta-state" \
    --require-uid 10001 \
    --max-depth 2 \
    --max-file-bytes 2097152 \
    --max-total-bytes 3145728 \
    --max-files 32 2>/dev/null || true)"
  cnt="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^file_count=/){sub(/^file_count=/,"",$i); print $i; exit}}' <<<"$meta")"
  dig="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^sha256=/){sub(/^sha256=/,"",$i); print $i; exit}}' <<<"$meta")"
  if [[ "${cnt:-0}" -gt 0 && -n "$dig" ]]; then
    total_staged=$((total_staged + cnt))
    combined_digests="${combined_digests}mta-state:${dig};"
  fi
fi

if [[ -d /var/lib/elektrine/dkim && ! -L /var/lib/elektrine/dkim ]]; then
  meta="$(/usr/local/bin/uki-seal stage-tree \
    --src /var/lib/elektrine/dkim \
    --dst "${stage_dir}/var/lib/elektrine/dkim" \
    --require-uid 10001 \
    --max-depth 2 \
    --max-file-bytes 131072 \
    --max-total-bytes 1048576 \
    --max-files 256 2>/dev/null || true)"
  cnt="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^file_count=/){sub(/^file_count=/,"",$i); print $i; exit}}' <<<"$meta")"
  dig="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^sha256=/){sub(/^sha256=/,"",$i); print $i; exit}}' <<<"$meta")"
  if [[ "${cnt:-0}" -gt 0 && -n "$dig" ]]; then
    total_staged=$((total_staged + cnt))
    combined_digests="${combined_digests}dkim:${dig};"
  fi
fi

[[ "$total_staged" -gt 0 && -n "$combined_digests" ]] || exit 0

stamp="/run/elektrine/mta-state.sha256"
if [[ -f "$stamp" && "$(cat "$stamp" 2>/dev/null || true)" == "$combined_digests" ]]; then
  exit 0
fi

mta_seal_args=(raw-seal --device "$raw_vault_dev" --domain mta-state --src-dir "$stage_dir" --seq-file /run/elektrine/mta-state.seq)
if [[ -f /opt/elektrine-mta/mta.env && ! -L /opt/elektrine-mta/mta.env ]]; then
  mta_seal_args+=(--wrap-key-env /opt/elektrine-mta/mta.env)
elif [[ -f /run/elektrine/role-env/mta.env && ! -L /run/elektrine/role-env/mta.env ]]; then
  mta_seal_args+=(--wrap-key-env /run/elektrine/role-env/mta.env)
fi
/usr/local/bin/uki-seal "${mta_seal_args[@]}"
printf '%s\n' "$combined_digests" > "$stamp"
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-seal-mta-state"

  cat > "${ROOTFS}/etc/systemd/system/elektrine-seal-mta-state.service" <<'EOF'
[Unit]
Description=Seal MTA runtime state (Bayes, enclave MX TLS, DKIM) with AMD SEV-SNP uki-seal
After=elektrine-mta-inbound.service elektrine-mta-outbound.service elektrine-uki-mount-data.service
Requires=elektrine-uki-mount-data.service

[Service]
Type=oneshot
PrivateTmp=true
LimitCORE=0
ExecStart=/usr/local/sbin/elektrine-seal-mta-state
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-seal-mta-state.timer" <<'EOF'
[Unit]
Description=Periodically seal MTA runtime state with AMD SEV-SNP uki-seal

[Timer]
OnBootSec=3m
OnUnitActiveSec=5m
AccuracySec=30s

[Install]
WantedBy=timers.target
EOF

  chmod 0644 \
    "${ROOTFS}/etc/systemd/system/elektrine-seal-mta-state.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-seal-mta-state.timer"

  if [[ "$PROFILE" == "mx" ]]; then
    install -d -m 0755 "${ROOTFS}/etc/systemd/system/timers.target.wants"
    ln -sf /etc/systemd/system/elektrine-seal-mta-state.timer "${ROOTFS}/etc/systemd/system/timers.target.wants/elektrine-seal-mta-state.timer"
  fi
fi

if [[ "$PROFILE" == "node" ]]; then
  cat > "${ROOTFS}/usr/local/sbin/elektrine-seal-node-apps-state" <<'EOF'
#!/usr/bin/env bash
# Root-owned helper that hardware-seals /var/lib/elektrine-node-apps into the
# ELKRAW01 `node-apps-state` A/B vault via AMD SEV-SNP uki-seal while network-
# facing daemons stay strictly PrivateDevices=true / DevicePolicy=closed.
set -euo pipefail

[[ -c /dev/sev-guest && -x /usr/local/bin/uki-seal && -d /var/lib/elektrine-node-apps ]] || exit 0

status_file="/run/elektrine-uki-mount.status"
raw_vault_dev=""
if [[ -f "$status_file" ]]; then
  raw_vault_dev="$(awk -F= '$1=="raw_vault_dev"{print $2; exit}' "$status_file" 2>/dev/null || true)"
fi
[[ -n "$raw_vault_dev" && -b "$raw_vault_dev" ]] || exit 0
[[ ! -L /var/lib/elektrine-node-apps ]] || exit 0

stage_dir="$(mktemp -d /tmp/elektrine-node-apps-stage.XXXXXX)"
trap 'rm -rf "$stage_dir" || true' EXIT
# Keep $stage_dir strictly 0700 root:root for its entire lifetime.
# Stage `/var/lib/elektrine-node-apps` strictly via `uki-seal stage-tree`,
# which traverses every path component atomically with openat(..., O_NOFOLLOW)
# and verifies regular-file type, UID 10001, and byte/file caps on each FD so
# a compromised app daemon can never race intermediate directory symlinks to
# exfiltrate sibling service secrets or hang the timer on a FIFO.
stage_meta="$(/usr/local/bin/uki-seal stage-tree \
  --src /var/lib/elektrine-node-apps \
  --dst "${stage_dir}/var/lib/elektrine-node-apps" \
  --require-uid 10001 \
  --max-depth 4 \
  --max-file-bytes 4194304 \
  --max-total-bytes 11534336 \
  --max-files 512)" || exit 0
file_count="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^file_count=/){sub(/^file_count=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
digest="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^sha256=/){sub(/^sha256=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
[[ "${file_count:-0}" -gt 0 && -n "$digest" ]] || exit 0

stamp="/run/elektrine/node-apps-state.sha256"
if [[ -f "$stamp" && "$(cat "$stamp" 2>/dev/null || true)" == "$digest" ]]; then
  exit 0
fi

seal_args=(raw-seal --device "$raw_vault_dev" --domain node-apps-state --src-dir "$stage_dir" --seq-file /run/elektrine/node-apps-state.seq)
if [[ -f /run/elektrine/node.env && ! -L /run/elektrine/node.env ]]; then
  seal_args+=(--wrap-key-env /run/elektrine/node.env)
fi
/usr/local/bin/uki-seal "${seal_args[@]}"

# Commit the monotonic (seq, state_sha256) floor to Elektrine before advancing
# $stamp so dropped floor commits retry on the next tick instead of silently
# widening a rollback window.
floor_committed=0
if [[ -r /run/elektrine/node-apps-state.seq && -r /run/elektrine/node.env && ! -L /run/elektrine/node.env ]]; then
  new_seq="$(tr -dc '0-9' < /run/elektrine/node-apps-state.seq 2>/dev/null || true)"
  read_env_val() {
    local k="$1" v=""
    v="$(awk -F= -v key="$k" '$1==key{print substr($0,index($0,"=")+1); exit}' /run/elektrine/node.env 2>/dev/null || true)"
    v="${v%$'\r'}"
    v="${v#\"}"
    v="${v%\"}"
    v="${v#\'}"
    v="${v%\'}"
    printf '%s' "$v"
  }
  node_pub_id="$(read_env_val NODE_PUBLIC_ID)"
  node_api_key="$(read_env_val NODE_API_KEY)"
  api_base="$(read_env_val ELEKTRINE_API_BASE_URL)"
  if [[ -z "$api_base" ]]; then
    api_base="https://elektrine.com"
  fi
  if [[ -n "$new_seq" && -n "$node_pub_id" && -n "$node_api_key" ]]; then
    state_floor_token="$(printf '%s' "elektrine-node-role-key-v1:state_floor" | UKI_HMAC_KEY="$node_api_key" /usr/local/bin/uki-seal hmac-sha256)"
    if [[ ! "$state_floor_token" =~ ^[0-9a-f]{64}$ ]]; then
      echo "elektrine-seal-node-apps-state: ERROR failed to derive state_floor token via uki-seal hmac-sha256" >&2
      exit 1
    fi
    for attempt in 1 2 3; do
      if printf '{"seq":%s,"state_sha256":"%s"}' "$new_seq" "$digest" \
        | NODE_HTTP_BEARER_TOKEN="$state_floor_token" /usr/local/bin/uki-seal node-http-post "${api_base%/}/api/compute/${node_pub_id}/state-floor" 10 >/dev/null 2>&1; then
        floor_committed=1
        break
      fi
      sleep 2
    done
    if [[ "$floor_committed" -ne 1 ]]; then
      echo "elektrine-seal-node-apps-state: WARN failed to commit monotonic state-floor seq=${new_seq}; will retry" >&2
      exit 1
    fi
  fi
fi
printf '%s\n' "$digest" > "$stamp"
EOF
  chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-seal-node-apps-state"

  cat > "${ROOTFS}/etc/systemd/system/elektrine-seal-node-apps-state.service" <<'EOF'
[Unit]
Description=Seal sovereign node apps state into ELKRAW01 with AMD SEV-SNP uki-seal
After=elektrine-uki-mount-data.service
Requires=elektrine-uki-mount-data.service

[Service]
Type=oneshot
PrivateTmp=true
LimitCORE=0
ExecStart=/usr/local/sbin/elektrine-seal-node-apps-state
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-seal-node-apps-shutdown.service" <<'EOF'
[Unit]
Description=Final shutdown seal of sovereign node apps state into ELKRAW01
After=elektrine-uki-mount-data.service elektrine-arblarg-node.service elektrine-social-pds.service elektrine-mail-bridge.service
Before=shutdown.target reboot.target halt.target

[Service]
Type=oneshot
RemainAfterExit=yes
PrivateTmp=true
LimitCORE=0
ExecStart=/bin/true
ExecStop=/usr/local/sbin/elektrine-seal-node-apps-state

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-seal-node-apps-state.timer" <<'EOF'
[Unit]
Description=Periodically seal sovereign node apps state with AMD SEV-SNP uki-seal

[Timer]
OnBootSec=2m
OnUnitActiveSec=2m
AccuracySec=20s

[Install]
WantedBy=timers.target
EOF

  chmod 0644 \
    "${ROOTFS}/etc/systemd/system/elektrine-seal-node-apps-state.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-seal-node-apps-shutdown.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-seal-node-apps-state.timer"
fi

# Print read-only non-secret boot diagnostics to console, with ALL interactive
# login shells, gettys, debug shells, emergency/rescue shells, and sudo disabled.
cat > "${ROOTFS}/usr/local/sbin/elektrine-uki-boot-status" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
{
  echo "=== Elektrine Sealed UKI Status ==="
  cat /etc/elektrine-uki-native 2>/dev/null || true
  cat /run/elektrine-uki-mount.status 2>/dev/null || echo "mount_status=missing"
  if [[ -r /run/elektrine/node-role-mask.sha256 ]]; then
    printf 'role_mask_digest=%s\n' "$(cat /run/elektrine/node-role-mask.sha256 2>/dev/null || true)"
  fi
  if [[ -r /run/elektrine/nftables-node.conf ]]; then
    grep -m1 '^# Public interface:' /run/elektrine/nftables-node.conf 2>/dev/null || true
  fi
  echo "--- lockdown ---"
  cat /sys/kernel/security/lockdown 2>/dev/null || echo "unknown"
  echo "--- interfaces ---"
  ip -br addr 2>/dev/null || true
  echo "--- routes ---"
  ip route 2>/dev/null | head -n 4 || true
  if ip link show wg-mesh >/dev/null 2>&1; then
    echo "--- wireguard (wg-mesh) ---"
    wg show wg-mesh latest-handshakes 2>/dev/null || true
  fi
  echo "--- units ---"
  for u in systemd-networkd elektrine-node-bootstrap elektrine-node-control-tls elektrine-mta-inbound elektrine-mta-outbound elektrine-monarch elektrine-dns-mirror elektrine-arblarg-node elektrine-social-pds elektrine-ap-relay elektrine-mail-bridge elektrine-maid-agent elektrine-edge elektrine-kt-witness caddy; do
    state="$(systemctl is-active "$u" 2>/dev/null || true)"
    printf '%s=%s ' "$u" "${state:-unknown}"
  done
  echo ""
  echo "==================================="
}
EOF
chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-uki-boot-status"

cat > "${ROOTFS}/etc/systemd/system/elektrine-uki-boot-status.service" <<'EOF'
[Unit]
Description=Print non-secret Elektrine sealed UKI boot summary to console
After=elektrine-uki-mount-data.service systemd-networkd.service

[Service]
Type=oneshot
StandardOutput=journal+console
StandardError=journal+console
ExecStart=/usr/local/sbin/elektrine-uki-boot-status

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${ROOTFS}/etc/systemd/system/elektrine-uki-boot-status.service"
ln -sf /etc/systemd/system/elektrine-uki-boot-status.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-uki-boot-status.service"

# Lock root and mask all interactive login, getty, debug, rescue, firstboot, and swap units.
chroot "$ROOTFS" /usr/sbin/usermod -s /usr/sbin/nologin root
chroot "$ROOTFS" /usr/bin/passwd -l root
for masked_unit in \
  getty@.service \
  serial-getty@.service \
  console-getty.service \
  container-getty@.service \
  autovt@.service \
  debug-shell.service \
  emergency.service \
  rescue.service \
  systemd-firstboot.service \
  systemd-pstore.service \
  sys-fs-pstore.mount \
  sys-kernel-debug.mount \
  sys-kernel-tracing.mount \
  swap.target \
  ctrl-alt-del.target; do
  ln -sf /dev/null "${ROOTFS}/etc/systemd/system/${masked_unit}"
done

# Strip untrusted systemd generators so an adversarial hypervisor cannot inject
# units/drop-ins via unmeasured SMBIOS Type 11 / QEMU fw_cfg credentials
# (systemd.extra-unit.*, systemd.unit-dropin.*), auto-mount/auto-swap host GPT
# partitions, trigger hibernate resume, or expose vsock/UNIX SSH listeners.
for gen in \
  systemd-debug-generator \
  systemd-gpt-auto-generator \
  systemd-import-generator \
  systemd-run-generator \
  systemd-sysv-generator \
  systemd-hibernate-resume-generator \
  systemd-veritysetup-generator \
  systemd-ssh-generator \
  systemd-getty-generator; do
  rm -f \
    "${ROOTFS}/usr/lib/systemd/system-generators/${gen}" \
    "${ROOTFS}/lib/systemd/system-generators/${gen}"
done

# Strip interactive login, privilege-escalation, getty, and remote-shell binaries
# shipped by Debian minbase (util-linux / login) so zero SSH or login binaries
# remain in the sealed SquashFS image and runtime_invariants passes on-host.
rm -f \
  "${ROOTFS}/usr/sbin/sshd" \
  "${ROOTFS}/sbin/sshd" \
  "${ROOTFS}/usr/bin/ssh" \
  "${ROOTFS}/usr/sbin/dropbear" \
  "${ROOTFS}/usr/bin/dropbear" \
  "${ROOTFS}/usr/sbin/telnetd" \
  "${ROOTFS}/usr/sbin/in.telnetd" \
  "${ROOTFS}/usr/sbin/rshd" \
  "${ROOTFS}/usr/sbin/in.rshd" \
  "${ROOTFS}/bin/su" \
  "${ROOTFS}/usr/bin/su" \
  "${ROOTFS}/bin/login" \
  "${ROOTFS}/usr/bin/login" \
  "${ROOTFS}/sbin/agetty" \
  "${ROOTFS}/usr/sbin/agetty" \
  "${ROOTFS}/usr/bin/doas" \
  "${ROOTFS}/usr/bin/gdb" \
  "${ROOTFS}/usr/bin/strace" \
  "${ROOTFS}/usr/bin/ltrace" \
  "${ROOTFS}/usr/bin/tcpdump" \
  "${ROOTFS}/usr/sbin/tcpdump" \
  "${ROOTFS}/bin/nc" \
  "${ROOTFS}/usr/bin/nc" \
  "${ROOTFS}/usr/bin/ncat" \
  "${ROOTFS}/usr/bin/socat" \
  "${ROOTFS}/usr/bin/scp" \
  "${ROOTFS}/usr/bin/sftp" \
  "${ROOTFS}/usr/sbin/rsyslogd" \
  "${ROOTFS}/usr/sbin/syslog-ng" \
  "${ROOTFS}/usr/sbin/auditd"

# Snapshot full sorted dpkg package list for independent third-party reproduction.
chroot "$ROOTFS" dpkg-query -W -f='${Package}=${Version}\n' | LC_ALL=C sort > "${WORK_DIR}/packages.txt"

# Ensure squashfs rootfs has clean identity and empty machine-id; systemd runs via switch_root.
rm -f "${ROOTFS}/etc/initrd-release"
: > "${ROOTFS}/etc/machine-id"

VMLINUZ="$(find "${ROOTFS}/boot" -maxdepth 1 -name 'vmlinuz-*' | sort | tail -n 1)"
if [[ -z "$VMLINUZ" ]]; then
  echo "ERROR: no kernel image found in ${ROOTFS}/boot" >&2
  exit 1
fi
KVER="$(basename "$VMLINUZ" | sed 's/^vmlinuz-//')"
cp "$VMLINUZ" "${WORK_DIR}/vmlinuz"
cp "${ROOTFS}/usr/lib/os-release" "${WORK_DIR}/os-release"

# Strip non-runtime artifacts and heavy bare-metal hardware drivers to minimize RAM footprint.
rm -rf "${ROOTFS}/boot/"* \
  "${ROOTFS}/var/cache/apt/"* \
  "${ROOTFS}/var/lib/apt/lists/"* \
  "${ROOTFS}/usr/share/doc/"* \
  "${ROOTFS}/usr/share/man/"* \
  "${ROOTFS}/usr/share/info/"* \
  "${ROOTFS}/usr/share/locale/"* \
  "${ROOTFS}/var/log/"* \
  "${ROOTFS}/tmp/"*

MOD_ROOT="${ROOTFS}/lib/modules/${KVER}/kernel"
if [[ -d "$MOD_ROOT" ]]; then
  rm -rf \
    "${MOD_ROOT}/drivers/gpu/drm/amd" \
    "${MOD_ROOT}/drivers/gpu/drm/nouveau" \
    "${MOD_ROOT}/drivers/gpu/drm/i915" \
    "${MOD_ROOT}/drivers/gpu/drm/xe" \
    "${MOD_ROOT}/drivers/gpu/drm/radeon" \
    "${MOD_ROOT}/drivers/media" \
    "${MOD_ROOT}/drivers/net/wireless" \
    "${MOD_ROOT}/drivers/bluetooth" \
    "${MOD_ROOT}/drivers/infiniband" \
    "${MOD_ROOT}/drivers/staging" \
    "${MOD_ROOT}/sound" \
    "${MOD_ROOT}/fs/ceph" \
    "${MOD_ROOT}/fs/cifs" \
    "${MOD_ROOT}/fs/btrfs" \
    "${MOD_ROOT}/fs/xfs" \
    "${MOD_ROOT}/fs/ocfs2" \
    "${MOD_ROOT}/fs/gfs2" \
    "${MOD_ROOT}/fs/9p" \
    "${MOD_ROOT}/fs/fuse" \
    "${MOD_ROOT}/net/9p" \
    "${MOD_ROOT}/drivers/firmware/qemu_fw_cfg"*
  rm -rf \
    "${MOD_ROOT}/fs/ext4" \
    "${MOD_ROOT}/fs/isofs" \
    "${MOD_ROOT}/fs/udf" \
    "${MOD_ROOT}/fs/fat" \
    "${MOD_ROOT}/fs/exfat" \
    "${MOD_ROOT}/fs/ntfs3" \
    "${MOD_ROOT}/drivers/cdrom"
  # Allowlist only squashfs, overlayfs, nls, and configfs under kernel/fs so
  # no Ring-0 block or network filesystem driver (ext4, f2fs, jfs, erofs,
  # bcachefs, nfs, etc.) can ever be autoloaded against untrusted host
  # storage. `configfs` is an in-memory pseudo-filesystem required by
  # `tsm.ko` -> `sev-guest.ko` on Linux 6.12+ for `/dev/sev-guest`.
  if [[ -d "${MOD_ROOT}/fs" ]]; then
    shopt -s nullglob
    for fs_entry in "${MOD_ROOT}/fs"/*; do
      fs_name="$(basename "$fs_entry")"
      case "$fs_name" in
        squashfs|overlayfs|nls|configfs) ;;
        *) rm -rf "$fs_entry" ;;
      esac
    done
    shopt -u nullglob
  fi
  chroot "$ROOTFS" depmod -a "$KVER"
  # Fail closed at build time if sev-guest.ko or its configfs.ko dependency
  # was accidentally pruned (would break /dev/sev-guest on Linux 6.12+).
  if ! grep -q 'sev-guest\.ko' "${ROOTFS}/lib/modules/${KVER}/modules.dep"; then
    echo "ERROR: sev-guest.ko missing from modules.dep after module pruning" >&2
    exit 1
  fi
  if ! find "${MOD_ROOT}/fs/configfs" -maxdepth 1 -name 'configfs.ko*' -print -quit 2>/dev/null | grep -q .; then
    echo "ERROR: configfs.ko missing after module pruning (required by tsm.ko/sev-guest.ko)" >&2
    exit 1
  fi
fi

# Extract stage-1 modules (loop, squashfs, overlay + transitive deps) decompressed as .ko.
mkdir -p \
  "${STAGE1}/bin" \
  "${STAGE1}/sbin" \
  "${STAGE1}/lib/modules" \
  "${STAGE1}/proc" \
  "${STAGE1}/sys" \
  "${STAGE1}/dev" \
  "${STAGE1}/mnt/uki" \
  "${STAGE1}/newroot"

python3 - <<'PY' "${ROOTFS}/lib/modules/${KVER}" "${STAGE1}/lib/modules"
import os
import subprocess
import sys

mod_dir, out_dir = sys.argv[1], sys.argv[2]
dep_file = os.path.join(mod_dir, "modules.dep")
deps = {}
if os.path.exists(dep_file):
    with open(dep_file, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or ":" not in line:
                continue
            mod, rhs = line.split(":", 1)
            deps[mod.strip()] = [d for d in rhs.split() if d]

wanted_prefixes = ("loop.ko", "squashfs.ko", "overlay.ko")
roots = sorted(
    m for m in deps if os.path.basename(m).startswith(wanted_prefixes)
)

ordered = []
seen = set()


def visit(mod: str) -> None:
    if mod in seen:
        return
    seen.add(mod)
    for d in deps.get(mod, []):
        visit(d)
    ordered.append(mod)


for r in roots:
    visit(r)

load_names = []
for rel in ordered:
    src = os.path.join(mod_dir, rel)
    if not os.path.exists(src):
        continue
    base = os.path.basename(rel)
    if base.endswith(".ko.xz"):
        ko_name = base[:-3]
        data = subprocess.check_output(["xz", "-dc", src])
    elif base.endswith(".ko.zst"):
        ko_name = base[:-4]
        data = subprocess.check_output(["zstd", "-dc", src])
    elif base.endswith(".ko"):
        ko_name = base
        with open(src, "rb") as fh:
            data = fh.read()
    else:
        continue
    dst = os.path.join(out_dir, ko_name)
    with open(dst, "wb") as fh:
        fh.write(data)
    os.chmod(dst, 0o644)
    load_names.append(ko_name)

with open(os.path.join(out_dir, "load.order"), "w", encoding="utf-8") as fh:
    for name in load_names:
        fh.write(name + "\n")
print("Stage-1 modules:", load_names)
PY

# Normalize timestamps and pack reproducible zstd-compressed squashfs rootfs.
find "$ROOTFS" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
env -u SOURCE_DATE_EPOCH mksquashfs \
  "$ROOTFS" \
  "${WORK_DIR}/rootfs.squashfs" \
  -comp zstd \
  -Xcompression-level 15 \
  -b 262144 \
  -noappend \
  -reproducible \
  -mkfs-time "${SOURCE_DATE_EPOCH}" \
  -all-time "${SOURCE_DATE_EPOCH}"

SQUASHFS_BYTES="$(wc -c < "${WORK_DIR}/rootfs.squashfs" | tr -d '[:space:]')"
mv "${WORK_DIR}/rootfs.squashfs" "${STAGE1}/rootfs.squashfs"
chmod 0400 "${STAGE1}/rootfs.squashfs"

# Install busybox-static and symlinks into tiny stage-1 initramfs.
BUSYBOX_BIN="$(command -v busybox)"
install -m 0755 "$BUSYBOX_BIN" "${STAGE1}/bin/busybox"
for cmd in sh mount umount mkdir mknod cp rm mv chmod chown sleep echo cat '[' test; do
  ln -sf /bin/busybox "${STAGE1}/bin/${cmd}"
done
for cmd in losetup insmod switch_root; do
  ln -sf /bin/busybox "${STAGE1}/sbin/${cmd}"
done

cat > "${STAGE1}/init" <<'EOF'
#!/bin/sh
set -eu
export PATH=/bin:/sbin

mount -t proc -o hidepid=2 proc /proc 2>/dev/null || mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

if [ -r /lib/modules/load.order ]; then
  while IFS= read -r mod || [ -n "$mod" ]; do
    [ -n "$mod" ] || continue
    insmod "/lib/modules/${mod}" >/dev/null 2>&1 || true
  done < /lib/modules/load.order
fi

mount -t tmpfs -o size=50%,mode=0700,noexec,nosuid,nodev tmpfs /mnt/uki
cp /rootfs.squashfs /mnt/uki/rootfs.squashfs
rm -f /rootfs.squashfs
chmod 0400 /mnt/uki/rootfs.squashfs

[ -e /dev/loop-control ] || sleep 1
LOOP_DEV="$(losetup -f 2>/dev/null || true)"
if [ -z "$LOOP_DEV" ]; then
  [ -b /dev/loop0 ] || mknod -m 0660 /dev/loop0 b 7 0
  LOOP_DEV="/dev/loop0"
fi
losetup -r "$LOOP_DEV" /mnt/uki/rootfs.squashfs
mount -t squashfs -o ro "$LOOP_DEV" /newroot

mount --move /mnt/uki /newroot/.uki

# All writable RAM overlays are mounted noexec,nosuid,nodev so executable code
# can ONLY run from the read-only measured squashfs (/usr).
for dir in etc opt var; do
  mkdir -p "/newroot/.uki/rw/${dir}/upper" "/newroot/.uki/rw/${dir}/work"
  mount -t overlay overlay \
    -o "noexec,nosuid,nodev,lowerdir=/newroot/${dir},upperdir=/newroot/.uki/rw/${dir}/upper,workdir=/newroot/.uki/rw/${dir}/work" \
    "/newroot/${dir}"
done
mount -t tmpfs -o size=128m,mode=1777,noexec,nosuid,nodev tmpfs /newroot/tmp
mount -t tmpfs -o size=256m,mode=0755,noexec,nosuid,nodev tmpfs /newroot/run

mount --move /dev /newroot/dev
mount --move /proc /newroot/proc
mount --move /sys /newroot/sys

exec switch_root /newroot /sbin/init
EOF
chmod 0755 "${STAGE1}/init"

UKI_CMDLINE='console=tty0 console=ttyS0,115200 earlyprintk=ttyS0,115200 consoleblank=0 net.ifnames=0 biosdevname=0 rdinit=/init lockdown=confidentiality debugfs=off module.sig_enforce=1 systemd.debug_shell=0 systemd.import_credentials=no systemd.gpt_auto=0 efi=noruntime init_on_alloc=1 slab_nomerge oops=panic panic=10 random.trust_bootloader=off random.trust_cpu=on'
if [[ "$UKI_REQUIRE_SMT_DISABLED" == "1" ]]; then
  UKI_CMDLINE="${UKI_CMDLINE} nosmt"
fi
printf '%s' "$UKI_CMDLINE" > "${WORK_DIR}/cmdline.txt"
printf '%s' "$KVER" > "${WORK_DIR}/uname.txt"

# Normalize stage-1 timestamps and pack uncompressed cpio (rootfs.squashfs is already zstd-15).
find "$STAGE1" -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +
(
  cd "$STAGE1"
  find . -print0 | LC_ALL=C sort -z | cpio --null -o --format=newc --reproducible 2>/dev/null
) > "${WORK_DIR}/initrd.img"

EFI_OUT="${OUT_DIR}/elektrine-${PROFILE}.efi"
python3 "${REPO_SRC}/deploy/uki/scripts/assemble_uki.py" \
  --os-release "${WORK_DIR}/os-release" \
  --cmdline "${WORK_DIR}/cmdline.txt" \
  --uname "${WORK_DIR}/uname.txt" \
  --linux "${WORK_DIR}/vmlinuz" \
  --initrd "${WORK_DIR}/initrd.img" \
  --output "$EFI_OUT"

sha256sum "$EFI_OUT" | awk '{print $1}' > "${EFI_OUT}.sha256"

UKI_BOOTSTRAP_PUBKEY_SHA256=""
if [[ -f "${ROOTFS}/etc/elektrine/uki-bootstrap-pubkey.ed25519" ]]; then
  UKI_BOOTSTRAP_PUBKEY_SHA256="$(sha256sum "${ROOTFS}/etc/elektrine/uki-bootstrap-pubkey.ed25519" | awk '{print $1}')"
fi

python3 - <<'PY' \
  "$EFI_OUT" \
  "${OUT_DIR}/elektrine-${PROFILE}.manifest.json" \
  "$PROFILE" \
  "$KVER" \
  "$SQUASHFS_BYTES" \
  "${WORK_DIR}/cmdline.txt" \
  "${WORK_DIR}/packages.txt" \
  "$ROOTFS" \
  "$UKI_DEBIAN_SNAPSHOT" \
  "$UKI_BUILDER_DEBIAN_SNAPSHOT" \
  "$SIGNED_BOOTSTRAP_ENFORCED" \
  "$UKI_BOOTSTRAP_PUBKEY_SHA256" \
  "$UKI_VCPU_COUNT" \
  "$UKI_VCPU_TYPE" \
  "$UKI_OVMF_SHA256" \
  "${REPO_SRC}/apps/elektrine/priv/security/servury_measured_releases.json" \
  "${REPO_SRC}/apps/elektrine/priv/security/vpsbg_measured_releases.json" \
  "${REPO_SRC}/apps/elektrine/priv/security/onidel_measured_releases.json" \
  "$UKI_MTA_TREE_SHA" \
  "$UKI_MAID_TREE_SHA" \
  "$UKI_SUITE_TREE_SHA" \
  "$UKI_DIR_TREE_SHA" \
  "$UKI_REQUIRE_SMT_DISABLED"
import hashlib, json, os, struct, sys

(
    efi_path,
    manifest_path,
    profile,
    kver,
    squashfs_bytes,
    cmdline_path,
    packages_path,
    rootfs,
    debian_snapshot,
    builder_debian_snapshot,
    signed_bootstrap_enforced,
    bootstrap_pubkey_sha256,
    vcpu_count,
    vcpu_type,
    ovmf_sha256,
    servury_releases_path,
    vpsbg_releases_path,
    onidel_releases_path,
    mta_tree_sha,
    maid_tree_sha,
    suite_tree_sha,
    uki_tree_sha,
    require_smt_disabled,
) = sys.argv[1:24]

def load_provider_releases(releases_path: str) -> dict:
    if not os.path.isfile(releases_path):
        return {}
    with open(releases_path, "r", encoding="utf-8") as fh:
        return json.load(fh)

def compute_provider_measurements(kernel_sha256_hex: str, cfg: dict) -> dict:
    if not cfg:
        return {}
    kernel_hash = bytes.fromhex(kernel_sha256_hex)
    empty_sha256 = hashlib.sha256(b"").digest()
    cmdline_hash = hashlib.sha256(b"\x00").digest()
    hdr_guid = bytes([0x06,0xD6,0x38,0x94,0x22,0x4F,0xC9,0x4C,0xB4,0x79,0xA7,0x93,0xD4,0x11,0xFD,0x21])
    cmd_guid = bytes([0xD8,0x2D,0xD0,0x97,0x20,0xBD,0x94,0x4C,0xAA,0x78,0xE7,0x71,0x4D,0x36,0xAB,0x2A])
    ini_guid = bytes([0x31,0xF7,0xBA,0x44,0x2F,0x3A,0xD7,0x4B,0x9A,0xF1,0x41,0xE2,0x91,0x69,0x78,0x1D])
    krn_guid = bytes([0x37,0x94,0xE7,0x4D,0xD2,0xAB,0x7F,0x42,0xB8,0x35,0xD5,0xB1,0x72,0xD2,0x04,0x5B])
    table = (
        hdr_guid + struct.pack("<H", 168)
        + cmd_guid + struct.pack("<H", 50) + cmdline_hash
        + ini_guid + struct.pack("<H", 50) + empty_sha256
        + krn_guid + struct.pack("<H", 50) + kernel_hash
    )
    def snp_upd(ld: bytes, page_type: int, gpa: int, sha384_bytes: bytes) -> bytes:
        page_info = ld + sha384_bytes + struct.pack("<HBBBBBB", 0x70, page_type, 0, 0, 0, 0, 0) + struct.pack("<Q", gpa)
        return hashlib.sha384(page_info).digest()
    out = {}
    for rel_name, prof in sorted((cfg.get("releases") or {}).items()):
        off = int(prof["hashes_page_offset"])
        page = (b"\x00" * off) + table + (b"\x00" * (4096 - off - len(table)))
        page_sha = hashlib.sha384(page).digest()
        base = snp_upd(bytes.fromhex(prof["pre_hashes_ld"]), 0x01, int(prof["hashes_page_gpa"]), page_sha)
        bsp = snp_upd(base, 0x02, 0xFFFFFFFFF000, bytes.fromhex(prof["bsp_vmsa_sha384"]))
        ap_sha = bytes.fromhex(prof["ap_vmsa_sha384"])
        per_vcpu = {"1": bsp.hex()}
        cur = bsp
        for v in range(2, 5):
            cur = snp_upd(cur, 0x02, 0xFFFFFFFFF000, ap_sha)
            per_vcpu[str(v)] = cur.hex()
        out[rel_name] = per_vcpu
    return out

with open(efi_path + ".sha256", "r", encoding="utf-8") as fh:
    digest = fh.read().strip()
with open(cmdline_path, "r", encoding="utf-8") as fh:
    cmdline = fh.read().strip()
with open(packages_path, "r", encoding="utf-8") as fh:
    packages = [line.strip() for line in fh if line.strip()]

binaries = {}
for rel in [
    "usr/local/bin/maid-node",
    "usr/local/bin/uki-seal",
    "usr/local/bin/elektrine-edge",
    "usr/local/bin/elektrine-dns-mirror",
    "usr/local/bin/elektrine-node-apps",
    "usr/local/bin/elektrined",
    "usr/local/bin/mta-inbound",
    "usr/local/bin/mta-outbound",
    "usr/local/bin/monarch",
    "usr/local/bin/kt-witness",
    "usr/bin/caddy",
    "usr/local/sbin/elektrine-node-bootstrap",
    "usr/local/sbin/elektrine-uki-mount-data",
    "usr/local/sbin/elektrine-seal-kt-witness-state",
    "usr/local/sbin/elektrine-seal-monarch-state",
    "usr/local/sbin/elektrine-seal-mta-state",
    "usr/local/sbin/elektrine-cert-sync",
    "usr/local/sbin/elektrine-mx-firewall-sets",
    "usr/local/sbin/elektrine-edge-ingress-tunnel",
]:
    full = os.path.join(rootfs, rel)
    if os.path.isfile(full):
        h = hashlib.sha256()
        with open(full, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        binaries["/" + rel] = h.hexdigest()

servury_cfg = load_provider_releases(servury_releases_path)
default_rel = servury_cfg.get("default_release") or ""
vpsbg_cfg = load_provider_releases(vpsbg_releases_path)
vpsbg_default_rel = vpsbg_cfg.get("default_release") or ""
vpsbg_ovmf_sha256 = (
    (vpsbg_cfg.get("releases") or {}).get(vpsbg_default_rel, {}).get("ovmf_sha256", "")
    if vpsbg_default_rel
    else ""
)
onidel_cfg = load_provider_releases(onidel_releases_path)
onidel_default_rel = onidel_cfg.get("default_release") or ""
onidel_ovmf_sha256 = (
    (onidel_cfg.get("releases") or {}).get(onidel_default_rel, {}).get("ovmf_sha256", "")
    if onidel_default_rel
    else ""
)
if not ovmf_sha256:
    if profile == "mx" and vpsbg_ovmf_sha256:
        ovmf_sha256 = vpsbg_ovmf_sha256
    elif default_rel:
        ovmf_sha256 = (servury_cfg.get("releases") or {}).get(default_rel, {}).get("ovmf_sha256", "")

efi_name = os.path.basename(efi_path)
sev_snp_measure_cmd = (
    f"sev-snp-measure --mode snp --vcpus={vcpu_count} "
    f"--vcpu-type={vcpu_type} --ovmf=/path/to/OVMF.fd --kernel={efi_name}"
)

manifest = {
    "profile": profile,
    "sealed": True,
    "no_ssh": True,
    "no_pull_agent": True,
    "no_cloud_init": True,
    "no_python": True,
    "no_curl": True,
    "no_jq": True,
    "attested_ram_bootstrap": True,
    "sev_snp_sealed_secrets": True,
    "require_sev_snp": True,
    "raw_vault_supported": True,
    "forbid_ext4_data": True,
    "require_smt_disabled": require_smt_disabled == "1",
    "edge_platform_cert_mode": "acme_ram" if profile == "edge" else None,
    "no_unmeasured_credentials": True,
    "no_gpt_auto": True,
    "nts_time_sync": True,
    "signed_bootstrap_enforced": signed_bootstrap_enforced == "true",
    "lockdown": "confidentiality",
    "cmdline": cmdline,
    "kernel": kver,
    "size_bytes": os.path.getsize(efi_path),
    "squashfs_bytes": int(squashfs_bytes),
    "sha256": digest,
    "vcpu_count": int(vcpu_count),
    "vcpu_type": vcpu_type,
    "sev_snp_measure_cmd": sev_snp_measure_cmd,
    "reproduce_cmd": f"./reproduce.sh --manifest {os.path.basename(manifest_path)}",
    "source_trees": {
        "elektrine_mta": mta_tree_sha,
        "maid_node": maid_tree_sha,
        "elektrine_suite": suite_tree_sha,
        "elektrine_uki": uki_tree_sha,
    },
    "binaries": binaries,
    "packages": packages,
}
if debian_snapshot:
    manifest["debian_snapshot"] = debian_snapshot
if builder_debian_snapshot:
    manifest["builder_debian_snapshot"] = builder_debian_snapshot
if bootstrap_pubkey_sha256:
    manifest["bootstrap_pubkey_sha256"] = bootstrap_pubkey_sha256
source_commits = {}
for k, env_name in (
    ("elektrine_mta", "UKI_MTA_COMMIT"),
    ("maid_node", "UKI_MAID_COMMIT"),
    ("elektrine_suite", "UKI_SUITE_COMMIT"),
):
    c = os.environ.get(env_name, "").strip()
    if c:
        source_commits[k] = c
if source_commits:
    manifest["source_commits"] = source_commits
if default_rel:
    manifest["servury_default_release"] = default_rel
if ovmf_sha256:
    manifest["ovmf_sha256"] = ovmf_sha256
servury_expected = compute_provider_measurements(digest, servury_cfg)
if servury_expected:
    manifest["servury_expected_measurements"] = servury_expected
if vpsbg_default_rel:
    manifest["vpsbg_default_release"] = vpsbg_default_rel
if vpsbg_ovmf_sha256:
    manifest["vpsbg_ovmf_sha256"] = vpsbg_ovmf_sha256
vpsbg_expected = compute_provider_measurements(digest, vpsbg_cfg)
if vpsbg_expected:
    manifest["vpsbg_expected_measurements"] = vpsbg_expected
if onidel_default_rel:
    manifest["onidel_default_release"] = onidel_default_rel
if onidel_ovmf_sha256:
    manifest["onidel_ovmf_sha256"] = onidel_ovmf_sha256
onidel_expected = compute_provider_measurements(digest, onidel_cfg)
if onidel_expected:
    manifest["onidel_expected_measurements"] = onidel_expected

with open(manifest_path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY

python3 "${REPO_SRC}/deploy/uki/scripts/verify_uki_manifest.py" \
  "${OUT_DIR}/elektrine-${PROFILE}.manifest.json"
