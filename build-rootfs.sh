#!/usr/bin/env bash
# Builds a reproducible RAM-only compressed-squashfs Debian 13 (trixie)
# Unified Kernel Image (no Docker runtime required; fits comfortably in 1.8 GiB RAM).
set -euo pipefail

PROFILE="mx"
OUT_DIR="/out"
WORK_DIR="${UKI_WORK_DIR:-/tmp/uki-build}"
REPO_SRC="${UKI_REPO_SRC:-/src}"
MAID_BIN="${UKI_MAID_BIN:-/usr/local/bin/maid-node}"
MTA_INBOUND_BIN="${UKI_MTA_INBOUND_BIN:-/usr/local/bin/mta-inbound}"
MTA_OUTBOUND_BIN="${UKI_MTA_OUTBOUND_BIN:-/usr/local/bin/mta-outbound}"
MONARCH_BIN="${UKI_MONARCH_BIN:-/usr/local/bin/monarch}"
KT_WITNESS_BIN="${UKI_KT_WITNESS_BIN:-/usr/local/bin/kt-witness}"
NETBIRD_BIN="${UKI_NETBIRD_BIN:-/usr/bin/netbird}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
UKI_MTA_TREE_SHA="${UKI_MTA_TREE_SHA:-baked}"
UKI_RSPAMD_SHA="${UKI_RSPAMD_SHA:-static}"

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
  mx|maid-node) ;;
  *)
    echo "Unsupported profile: $PROFILE (expected mx or maid-node)" >&2
    exit 1
    ;;
esac

export SOURCE_DATE_EPOCH
export TZ=UTC
export LC_ALL=C

ROOTFS="${WORK_DIR}/rootfs"
STAGE1="${WORK_DIR}/stage1"
rm -rf "$WORK_DIR"
mkdir -p "$ROOTFS" "$STAGE1" "$OUT_DIR"

PACKAGES=(
  linux-image-amd64
  systemd
  systemd-sysv
  udev
  dbus
  iproute2
  iputils-ping
  ca-certificates
  curl
  jq
  cloud-init
  netplan.io
  systemd-resolved
  openssh-server
  sudo
  nftables
  iptables
  wireguard-tools
  procps
  e2fsprogs
  util-linux
  openssl
  kmod
  python3
  python3-yaml
)

if [[ "$PROFILE" == "mx" ]]; then
  PACKAGES+=(rspamd)
fi

PKG_CSV="$(IFS=,; echo "${PACKAGES[*]}")"

mmdebstrap \
  --mode=root \
  --variant=minbase \
  --arch=amd64 \
  --include="$PKG_CSV" \
  trixie \
  "$ROOTFS" \
  http://deb.debian.org/debian

# Base directories for measured config, overlays, and agents.
install -d -m 0700 "${ROOTFS}/.uki"
install -d -m 0755 \
  "${ROOTFS}/usr/local/bin" \
  "${ROOTFS}/usr/local/sbin" \
  "${ROOTFS}/usr/local/libexec" \
  "${ROOTFS}/etc/systemd/network" \
  "${ROOTFS}/etc/elektrine-pull-agent" \
  "${ROOTFS}/etc/nftables.d" \
  "${ROOTFS}/etc/sysctl.d" \
  "${ROOTFS}/etc/modprobe.d" \
  "${ROOTFS}/etc/modules-load.d" \
  "${ROOTFS}/etc/systemd/coredump.conf.d" \
  "${ROOTFS}/etc/security/limits.d" \
  "${ROOTFS}/etc/systemd/journald.conf.d" \
  "${ROOTFS}/etc/systemd/resolved.conf.d" \
  "${ROOTFS}/etc/ssh/sshd_config.d" \
  "${ROOTFS}/etc/tmpfiles.d" \
  "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service.d" \
  "${ROOTFS}/etc/systemd/system/elektrine-pull-agent.service.d" \
  "${ROOTFS}/etc/systemd/system/sysinit.target.wants" \
  "${ROOTFS}/etc/systemd/system/multi-user.target.wants" \
  "${ROOTFS}/etc/systemd/system/timers.target.wants" \
  "${ROOTFS}/opt/elektrine/certs" \
  "${ROOTFS}/mnt/data" \
  "${ROOTFS}/var/lib/elektrine-pull-agent"

install -m 0755 "$MAID_BIN" "${ROOTFS}/usr/local/bin/maid-node"
install -m 0644 "${REPO_SRC}/deploy/host/elektrine-artifact-signing.pub" "${ROOTFS}/etc/elektrine-pull-agent/signing.pub"
install -m 0755 "${REPO_SRC}/deploy/uki/scripts/elektrine-uki-mount-data.sh" "${ROOTFS}/usr/local/sbin/elektrine-uki-mount-data"
install -m 0755 "${REPO_SRC}/deploy/uki/scripts/import_disk_network.py" "${ROOTFS}/usr/local/libexec/elektrine-uki-import-network"
install -m 0755 "${REPO_SRC}/scripts/deploy/pull_agent.sh" "${ROOTFS}/usr/local/sbin/elektrine-pull-agent"
install -m 0755 "${REPO_SRC}/scripts/deploy/mta_deploy.sh" "${ROOTFS}/usr/local/sbin/elektrine-mta-deploy"
install -m 0755 "${REPO_SRC}/scripts/deploy/sync_mx_cert.sh" "${ROOTFS}/usr/local/sbin/elektrine-cert-sync"
install -m 0755 "${REPO_SRC}/deploy/infra/templates/mx-firewall.sh" "${ROOTFS}/usr/local/sbin/elektrine-firewall"

printf 'profile=%s\n' "$PROFILE" > "${ROOTFS}/etc/elektrine-uki-native"
chmod 0644 "${ROOTFS}/etc/elektrine-uki-native"

# Render MX nftables guard matching inventory defaults (eth0, 95.173.206.45, UDP 51820+51822).
python3 - <<'PY' "${REPO_SRC}/deploy/infra/templates/mx-guard.nft.j2" "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft"
import sys
_src_path, dst_path = sys.argv[1], sys.argv[2]
rendered = """# Elektrine Bulgaria primary MX public interface guard (measured UKI).
table inet elektrine_guard {
  set ssh_meter_v4 { type ipv4_addr; flags dynamic; timeout 30s; }
  set ssh_meter_v6 { type ipv6_addr; flags dynamic; timeout 30s; }
  set mail_meter_v4 { type ipv4_addr; flags dynamic; timeout 30s; }
  set mail_meter_v6 { type ipv6_addr; flags dynamic; timeout 30s; }

  chain tcp_sanity {
    tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop
    tcp flags & (syn|fin|rst|psh|ack|urg) == (fin|syn|rst|psh|ack|urg) counter drop
    tcp flags & (syn|fin) == (syn|fin) counter drop
    tcp flags & (syn|rst) == (syn|rst) counter drop
    tcp flags != syn / fin,syn,rst,ack ct state new counter drop
  }

  chain subnet_rate_guard {
    ip saddr 95.173.206.45 return
    ip saddr { 45.76.29.191 } return
    ip6 saddr { 2001:19f0:5c00:4221::/64 } return
    ip protocol tcp tcp dport 22 update @ssh_meter_v4 { ip saddr & 255.255.255.0 limit rate over 15/minute burst 20 packets } counter drop
    ip6 nexthdr tcp tcp dport 22 update @ssh_meter_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 15/minute burst 20 packets } counter drop
    ip protocol tcp tcp dport 25 update @mail_meter_v4 { ip saddr & 255.255.255.0 limit rate over 60/minute burst 90 packets } counter drop
    ip6 nexthdr tcp tcp dport 25 update @mail_meter_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 60/minute burst 90 packets } counter drop
  }

  chain public_input {
    type filter hook input priority -10; policy accept;
    iifname != "eth0" return
    ct state invalid counter drop
    ct state established,related accept
    meta l4proto tcp jump tcp_sanity
    ip protocol icmp icmp type echo-request limit rate over 20/second burst 40 packets counter drop
    ip6 nexthdr ipv6-icmp icmpv6 type echo-request limit rate over 20/second burst 40 packets counter drop
    meta l4proto { icmp, ipv6-icmp } accept
    jump subnet_rate_guard
    tcp dport { 22, 25 } accept
    udp dport { 51820, 51822 } accept
    ip saddr 95.173.206.45 tcp dport 8090 accept
    counter drop
  }

  chain forward_guard {
    type filter hook forward priority -10; policy accept;
    iifname != "eth0" return
    ct status dnat meta l4proto tcp ct original proto-dst 8090 ip saddr != 95.173.206.45 counter drop
    ct status dnat meta nfproto ipv6 meta l4proto tcp ct original proto-dst 8090 counter drop
    ct status dnat meta l4proto tcp ct original proto-dst 25 jump subnet_rate_guard
  }
}
"""
with open(dst_path, "w", encoding="utf-8") as fh:
    fh.write(rendered)
PY
chmod 0644 "${ROOTFS}/etc/nftables.d/elektrine-mx-guard.nft"

# Hardening drop-ins.
install -m 0644 "${REPO_SRC}/deploy/host/etc/sysctl.d/90-elektrine-security.conf" "${ROOTFS}/etc/sysctl.d/90-elektrine-security.conf"
install -m 0644 "${REPO_SRC}/deploy/infra/templates/sysctl-hardening-extra.conf" "${ROOTFS}/etc/sysctl.d/91-elektrine-hardening.conf"
cat > "${ROOTFS}/etc/sysctl.d/92-elektrine-uki.conf" <<'EOF'
net.ipv4.ip_nonlocal_bind = 1
net.ipv6.ip_nonlocal_bind = 1
EOF
chmod 0644 "${ROOTFS}/etc/sysctl.d/92-elektrine-uki.conf"

install -m 0644 "${REPO_SRC}/deploy/infra/templates/modprobe-blacklist.conf" "${ROOTFS}/etc/modprobe.d/90-elektrine-blacklist.conf"
cat > "${ROOTFS}/etc/modules-load.d/elektrine-vpn.conf" <<'EOF'
wireguard
nf_nat
nft_chain_nat
nft_masq
xt_MASQUERADE
xt_conntrack
EOF
chmod 0644 "${ROOTFS}/etc/modules-load.d/elektrine-vpn.conf"
install -m 0644 "${REPO_SRC}/deploy/infra/templates/no-coredump-systemd.conf" "${ROOTFS}/etc/systemd/coredump.conf.d/90-elektrine-no-coredump.conf"
install -m 0644 "${REPO_SRC}/deploy/infra/templates/no-coredump-limits.conf" "${ROOTFS}/etc/security/limits.d/90-elektrine-no-coredump.conf"
install -m 0644 "${REPO_SRC}/deploy/host/etc/ssh/sshd_config.d/00-elektrine-hardening.conf" "${ROOTFS}/etc/ssh/sshd_config.d/00-elektrine-hardening.conf"
install -m 0644 "${REPO_SRC}/deploy/host/etc/ssh/sshd_config.d/30-elektrine-no-ip-logging.conf" "${ROOTFS}/etc/ssh/sshd_config.d/30-elektrine-no-ip-logging.conf"
printf '[Journal]\nStorage=volatile\nRuntimeMaxUse=32M\n' > "${ROOTFS}/etc/systemd/journald.conf.d/elektrine-maid-ram-only.conf"
printf '[Resolve]\nLLMNR=no\nMulticastDNS=no\nFallbackDNS=1.1.1.1 9.9.9.9\n' > "${ROOTFS}/etc/systemd/resolved.conf.d/elektrine.conf"
ln -sf /run/systemd/resolve/stub-resolv.conf "${ROOTFS}/etc/resolv.conf"
cat > "${ROOTFS}/etc/systemd/network/99-elektrine-dhcp.network" <<'EOF'
[Match]
Name=eth* en*

[Network]
DHCP=yes
IPv6AcceptRA=yes
EOF
chmod 0644 "${ROOTFS}/etc/systemd/network/99-elektrine-dhcp.network"
printf 'elektrine-mx\n' > "${ROOTFS}/etc/hostname"

# Common systemd units.
install -m 0644 "${REPO_SRC}/deploy/uki/scripts/elektrine-uki-mount-data.service" "${ROOTFS}/etc/systemd/system/elektrine-uki-mount-data.service"
install -m 0644 "${REPO_SRC}/deploy/host/etc/systemd/system/elektrine-firewall.service" "${ROOTFS}/etc/systemd/system/elektrine-firewall.service"
install -m 0644 "${REPO_SRC}/scripts/maid/elektrine-maid-agent.service" "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service"

cat > "${ROOTFS}/etc/systemd/system/elektrine-maid-agent.service.d/condition.conf" <<'EOF'
[Unit]
ConditionPathExists=/etc/elektrine-maid-agent.env
After=elektrine-uki-mount-data.service
EOF

ln -sf /etc/systemd/system/elektrine-uki-mount-data.service "${ROOTFS}/etc/systemd/system/sysinit.target.wants/elektrine-uki-mount-data.service"
ln -sf /etc/systemd/system/elektrine-firewall.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-firewall.service"
ln -sf /etc/systemd/system/elektrine-maid-agent.service "${ROOTFS}/etc/systemd/system/multi-user.target.wants/elektrine-maid-agent.service"
chroot "$ROOTFS" systemctl enable \
  systemd-networkd.service \
  systemd-networkd-wait-online.service \
  systemd-resolved.service

if [[ "$PROFILE" == "mx" ]]; then
  # Match UID/GID 10001 used by mta-inbound, mta-outbound, and kt-witness.
  chroot "$ROOTFS" /usr/sbin/groupadd -g 10001 -r elektrine || true
  chroot "$ROOTFS" /usr/sbin/useradd -u 10001 -r -g elektrine -s /usr/sbin/nologin -d /nonexistent -M elektrine || true

  install -d -m 0755 \
    "${ROOTFS}/opt/elektrine-mta/bin" \
    "${ROOTFS}/opt/elektrine-mta/config/rspamd/local.d" \
    "${ROOTFS}/opt/elektrine-mta/config/rspamd/override.d" \
    "${ROOTFS}/opt/elektrine-monarch" \
    "${ROOTFS}/etc/rspamd/local.d" \
    "${ROOTFS}/etc/rspamd/override.d" \
    "${ROOTFS}/etc/netbird" \
    "${ROOTFS}/var/log/netbird"
  install -d -m 0750 -o 10001 -g 10001 \
    "${ROOTFS}/etc/elektrine/legacy-dkim" \
    "${ROOTFS}/var/lib/elektrine/dkim" \
    "${ROOTFS}/var/lib/kt-witness"
  install -d -m 0700 "${ROOTFS}/var/lib/netbird"
  mkdir -p "${ROOTFS}/var/lib/rspamd" "${ROOTFS}/var/log/rspamd"
  chmod 0750 "${ROOTFS}/var/lib/rspamd" "${ROOTFS}/var/log/rspamd"

  install -m 0755 "$MTA_INBOUND_BIN" "${ROOTFS}/usr/local/bin/mta-inbound"
  install -m 0755 "$MTA_OUTBOUND_BIN" "${ROOTFS}/usr/local/bin/mta-outbound"
  install -m 0755 "$MONARCH_BIN" "${ROOTFS}/usr/local/bin/monarch"
  install -m 0755 "$KT_WITNESS_BIN" "${ROOTFS}/usr/local/bin/kt-witness"
  install -m 0755 "$NETBIRD_BIN" "${ROOTFS}/usr/bin/netbird"

  # Seed updatable MTA binaries + deployer into /opt overlay so /usr remains strictly ro.
  install -m 0755 "$MTA_INBOUND_BIN" "${ROOTFS}/opt/elektrine-mta/bin/mta-inbound"
  install -m 0755 "$MTA_OUTBOUND_BIN" "${ROOTFS}/opt/elektrine-mta/bin/mta-outbound"
  install -m 0755 "${REPO_SRC}/scripts/deploy/mta_deploy.sh" "${ROOTFS}/opt/elektrine-mta/mta_deploy.sh"

  if [[ "$UKI_MTA_TREE_SHA" =~ ^[0-9a-f]{7,40}$ ]]; then
    cat > "${ROOTFS}/opt/elektrine-mta/.release.env" <<EOF
MTA_IMAGE_TAG=${UKI_MTA_TREE_SHA}
MTA_TREE_SHA=${UKI_MTA_TREE_SHA}
CLAMAV_CONFIG_SHA=disabled
RSPAMD_CONFIG_SHA=${UKI_RSPAMD_SHA}
EOF
    chmod 0644 "${ROOTFS}/opt/elektrine-mta/.release.env"
  fi

  for cfg_sub in local.d override.d; do
    shopt -s nullglob
    for cfg in "${REPO_SRC}/elektrine-mta/config/rspamd/${cfg_sub}"/*; do
      [[ -f "$cfg" ]] || continue
      base="$(basename "$cfg")"
      install -m 0644 "$cfg" "${ROOTFS}/etc/rspamd/${cfg_sub}/${base}"
      install -m 0644 "$cfg" "${ROOTFS}/opt/elektrine-mta/config/rspamd/${cfg_sub}/${base}"
    done
    shopt -u nullglob
  done

  cat > "${ROOTFS}/etc/tmpfiles.d/elektrine-mta.conf" <<'EOF'
d /run/elektrine 1777 root root -
d /run/rspamd 0755 _rspamd _rspamd -
d /var/lib/rspamd 0750 _rspamd _rspamd -
d /var/log/rspamd 0750 _rspamd _rspamd -
d /var/lib/elektrine/dkim 0750 10001 10001 -
d /var/lib/kt-witness 0750 10001 10001 -
EOF
  chmod 0644 "${ROOTFS}/etc/tmpfiles.d/elektrine-mta.conf"

  # Mask upstream rspamd package unit; we manage hardened elektrine-rspamd.service.
  ln -sf /dev/null "${ROOTFS}/etc/systemd/system/rspamd.service"

  cat > "${ROOTFS}/etc/systemd/system/netbird.service" <<'EOF'
[Unit]
Description=NetBird mesh network client
ConditionPathExists=/var/lib/netbird/default.json
After=network-online.target elektrine-uki-mount-data.service
Wants=network-online.target
Before=elektrine-mta-outbound.service elektrine-monarch.service

[Service]
Type=simple
ExecStart=/usr/bin/netbird service run --log-level info --daemon-addr unix:///run/netbird.sock --log-file console
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-rspamd.service" <<'EOF'
[Unit]
Description=Elektrine Rspamd scanner
After=network-online.target systemd-tmpfiles-setup.service elektrine-uki-mount-data.service
Wants=network-online.target

[Service]
Type=simple
User=_rspamd
Group=_rspamd
RuntimeDirectory=rspamd
ExecStartPre=+/bin/mkdir -p /run/elektrine /var/lib/rspamd /var/log/rspamd
ExecStartPre=+/bin/chmod 1777 /run/elektrine
ExecStartPre=+/bin/chown -R _rspamd:_rspamd /var/lib/rspamd /var/log/rspamd
ExecStart=/usr/bin/rspamd -f -c /etc/rspamd/rspamd.conf
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
LimitCORE=0
MemoryMax=512M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/run/elektrine /var/lib/rspamd /var/log/rspamd
PrivateTmp=true
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-mta-outbound.service" <<'EOF'
[Unit]
Description=Elektrine MTA Outbound Daemon
ConditionPathExists=/opt/elektrine-mta/mta.env
After=network-online.target systemd-tmpfiles-setup.service netbird.service elektrine-uki-mount-data.service elektrine-rspamd.service
Wants=network-online.target elektrine-rspamd.service

[Service]
Type=simple
Environment=ELEKTRINE_PRIMARY_DOMAIN=elektrine.com
Environment=ELEKTRINE_DKIM_DIR=/var/lib/elektrine/dkim
Environment=ELEKTRINE_LEGACY_DKIM_DIRS=/etc/elektrine/legacy-dkim
Environment=ELEKTRINE_DKIM_SELECTOR=default
Environment=ELEKTRINE_RSPAMD_SOCKET=/run/elektrine/rspamd.sock
Environment=ELEKTRINE_DNS_SERVERS=1.1.1.1:53,9.9.9.9:53
Environment=ELEKTRINE_DNSSEC_VALIDATE=1
EnvironmentFile=/opt/elektrine-mta/mta.env
ExecStart=/opt/elektrine-mta/bin/mta-outbound
Restart=always
RestartSec=2
CapabilityBoundingSet=CAP_IPC_LOCK CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID
LimitMEMLOCK=536870912
LimitCORE=0
MemoryMax=512M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/elektrine/dkim /run/elektrine
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-mta-inbound.service" <<'EOF'
[Unit]
Description=Elektrine MTA Inbound Daemon
ConditionPathExists=/opt/elektrine-mta/mta.env
ConditionPathExists=/opt/elektrine/certs/elektrine.com.fullchain.pem
After=network-online.target systemd-tmpfiles-setup.service netbird.service elektrine-uki-mount-data.service elektrine-rspamd.service elektrine-mta-outbound.service
Wants=network-online.target elektrine-rspamd.service elektrine-mta-outbound.service

[Service]
Type=simple
Environment=ELEKTRINE_MX_HOSTNAME=mx.elektrine.com
Environment=ELEKTRINE_MX_ROLE=primary
Environment=ELEKTRINE_MX_COUNTRY=BG
Environment=ELEKTRINE_SMTP_LISTEN_V4=0.0.0.0:25
Environment=ELEKTRINE_SMTP_LISTEN_V6=[::]:25
Environment=ELEKTRINE_OUTBOUND_HTTP_URL=http://127.0.0.1:18080
Environment=ELEKTRINE_TLS_CERT=/opt/elektrine/certs/elektrine.com.fullchain.pem
Environment=ELEKTRINE_TLS_KEY=/opt/elektrine/certs/elektrine.com.key.pem
Environment=ELEKTRINE_RSPAMD_SOCKET=/run/elektrine/rspamd.sock
EnvironmentFile=/opt/elektrine-mta/mta.env
ExecStart=/opt/elektrine-mta/bin/mta-inbound
Restart=always
RestartSec=2
CapabilityBoundingSet=CAP_IPC_LOCK CAP_NET_BIND_SERVICE CAP_DAC_READ_SEARCH CAP_SETUID CAP_SETGID
LimitMEMLOCK=1073741824
LimitCORE=0
MemoryMax=512M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/run/elektrine
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-monarch.service" <<'EOF'
[Unit]
Description=Elektrine Monarch RAM Oracle
ConditionPathExists=/opt/elektrine-monarch/monarch.env
After=network-online.target netbird.service elektrine-uki-mount-data.service
Wants=network-online.target

[Service]
Type=simple
Environment=ELEKTRINE_ORACLE_ONLY=1
Environment=MONARCH_LOCAL_ADDR=127.0.0.1:18081
EnvironmentFile=/opt/elektrine-monarch/monarch.env
ExecStart=/usr/local/bin/monarch daemon
Restart=always
RestartSec=2
CapabilityBoundingSet=CAP_IPC_LOCK CAP_SETUID CAP_SETGID
LimitMEMLOCK=infinity
LimitCORE=0
MemoryMax=128M
NoNewPrivileges=true
ProtectSystem=strict
PrivateTmp=true
ProtectHome=true
ProtectControlGroups=true
ProtectKernelModules=true
ProtectKernelTunables=true
LockPersonality=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-kt-witness.service" <<'EOF'
[Unit]
Description=Elektrine Key Transparency Witness
ConditionPathExists=/etc/elektrine-kt-witness.env
After=network-online.target systemd-tmpfiles-setup.service elektrine-uki-mount-data.service
Wants=network-online.target

[Service]
Type=simple
User=elektrine
Group=elektrine
Environment=KT_WITNESS_LISTEN=0.0.0.0:8090
Environment=KT_WITNESS_KEY_FILE=/var/lib/kt-witness/witness.key
Environment=KT_WITNESS_STATE_FILE=/var/lib/kt-witness/state.json
EnvironmentFile=/etc/elektrine-kt-witness.env
ExecStart=/usr/local/bin/kt-witness serve
Restart=always
RestartSec=3
CapabilityBoundingSet=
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

[Install]
WantedBy=multi-user.target
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-pull-agent.service" <<'EOF'
[Unit]
Description=Elektrine Edge Pull Deploy Agent
After=network-online.target elektrine-uki-mount-data.service elektrine-mta-inbound.service
Wants=network-online.target

[Service]
Type=oneshot
Environment=MTA_DEPLOY_BIN=/opt/elektrine-mta/mta_deploy.sh
EnvironmentFile=/etc/elektrine-pull-agent/env
ExecStart=/usr/local/sbin/elektrine-pull-agent
PrivateTmp=true
ProtectHome=true
NoNewPrivileges=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
LockPersonality=true
RestrictSUIDSGID=true
EOF
  cat > "${ROOTFS}/etc/systemd/system/elektrine-pull-agent.service.d/condition.conf" <<'EOF'
[Unit]
ConditionPathExists=/etc/elektrine-pull-agent/env
EOF

  cat > "${ROOTFS}/etc/systemd/system/elektrine-cert-sync.service" <<'EOF'
[Unit]
Description=Sync public TLS certificate chain for Elektrine MX
After=network-online.target elektrine-uki-mount-data.service elektrine-mta-inbound.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/elektrine-cert-sync
EOF

  chmod 0644 \
    "${ROOTFS}/etc/systemd/system/netbird.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-rspamd.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-mta-outbound.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-mta-inbound.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-monarch.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-kt-witness.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-pull-agent.service" \
    "${ROOTFS}/etc/systemd/system/elektrine-cert-sync.service"

  install -m 0644 "${REPO_SRC}/deploy/infra/templates/pull-agent.timer" "${ROOTFS}/etc/systemd/system/elektrine-pull-agent.timer"
  install -m 0644 "${REPO_SRC}/deploy/infra/templates/mx-cert-sync.timer" "${ROOTFS}/etc/systemd/system/elektrine-cert-sync.timer"

  for unit in \
    netbird.service \
    elektrine-rspamd.service \
    elektrine-mta-outbound.service \
    elektrine-mta-inbound.service \
    elektrine-monarch.service \
    elektrine-kt-witness.service; do
    ln -sf "/etc/systemd/system/${unit}" "${ROOTFS}/etc/systemd/system/multi-user.target.wants/${unit}"
  done

  ln -sf /etc/systemd/system/elektrine-pull-agent.timer "${ROOTFS}/etc/systemd/system/timers.target.wants/elektrine-pull-agent.timer"
  ln -sf /etc/systemd/system/elektrine-cert-sync.timer "${ROOTFS}/etc/systemd/system/timers.target.wants/elektrine-cert-sync.timer"
fi

# Preserve boot diagnostics on tty1 and print non-secret UKI network/service status above login.
mkdir -p "${ROOTFS}/etc/systemd/system/getty@tty1.service.d"
cat > "${ROOTFS}/etc/systemd/system/getty@tty1.service.d/noclear.conf" <<'EOF'
[Service]
TTYVTDisallocate=no
ExecStart=
ExecStart=-/sbin/agetty --noclear -o '-p -- \\u' -- %I $TERM
EOF
chmod 0644 "${ROOTFS}/etc/systemd/system/getty@tty1.service.d/noclear.conf"

cat > "${ROOTFS}/usr/local/sbin/elektrine-uki-boot-status" <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
{
  echo "=== Elektrine UKI Status ==="
  cat /etc/elektrine-uki-native 2>/dev/null || true
  cat /run/elektrine-uki-mount.status 2>/dev/null || echo "mount_status=missing"
  echo "--- block devices ---"
  lsblk -nr -o NAME,FSTYPE,SIZE,LABEL 2>/dev/null || true
  echo "--- interfaces ---"
  ip -br addr 2>/dev/null || true
  echo "--- routes ---"
  ip route 2>/dev/null | head -n 4 || true
  echo "--- units ---"
  for u in systemd-networkd ssh netbird elektrine-mta-inbound; do
    state="$(systemctl is-active "$u" 2>/dev/null || true)"
    printf '%s=%s ' "$u" "${state:-unknown}"
  done
  echo ""
  echo "============================"
} > /etc/issue
cat /etc/issue
EOF
chmod 0755 "${ROOTFS}/usr/local/sbin/elektrine-uki-boot-status"

cat > "${ROOTFS}/etc/systemd/system/elektrine-uki-boot-status.service" <<'EOF'
[Unit]
Description=Write non-secret Elektrine UKI boot summary before login prompt
After=elektrine-uki-mount-data.service systemd-networkd.service ssh.service
Before=getty@tty1.service serial-getty@ttyS0.service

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

# Create linuxuser with passwordless sudo for SSH admin access.
chroot "$ROOTFS" /usr/sbin/useradd -m -s /bin/bash -G sudo linuxuser || true
printf 'linuxuser ALL=(ALL) NOPASSWD:ALL\n' > "${ROOTFS}/etc/sudoers.d/linuxuser"
chmod 0440 "${ROOTFS}/etc/sudoers.d/linuxuser"

# Preserve SSH host keys copied from /dev/sda1 across cloud-init boots.
mkdir -p "${ROOTFS}/etc/cloud/cloud.cfg.d"
printf 'ssh_deletekeys: false\n' > "${ROOTFS}/etc/cloud/cloud.cfg.d/99-preserve-ssh-keys.cfg"
chmod 0644 "${ROOTFS}/etc/cloud/cloud.cfg.d/99-preserve-ssh-keys.cfg"

# Ensure squashfs rootfs has clean identity and empty machine-id; systemd runs via switch_root.
rm -f "${ROOTFS}/etc/initrd-release" "${ROOTFS}/etc/ssh/ssh_host_"*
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
    "${MOD_ROOT}/fs/gfs2"
  chroot "$ROOTFS" depmod -a "$KVER"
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

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

if [ -r /lib/modules/load.order ]; then
  while IFS= read -r mod || [ -n "$mod" ]; do
    [ -n "$mod" ] || continue
    insmod "/lib/modules/${mod}" >/dev/null 2>&1 || true
  done < /lib/modules/load.order
fi

mount -t tmpfs -o size=50%,mode=0700 tmpfs /mnt/uki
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

for dir in etc home opt var; do
  mkdir -p "/newroot/.uki/rw/${dir}/upper" "/newroot/.uki/rw/${dir}/work"
  mount -t overlay overlay \
    -o "lowerdir=/newroot/${dir},upperdir=/newroot/.uki/rw/${dir}/upper,workdir=/newroot/.uki/rw/${dir}/work" \
    "/newroot/${dir}"
done

mount --move /dev /newroot/dev
mount --move /proc /newroot/proc
mount --move /sys /newroot/sys

exec switch_root /newroot /sbin/init
EOF
chmod 0755 "${STAGE1}/init"

printf 'console=tty0 console=ttyS0,115200 earlyprintk=ttyS0,115200 consoleblank=0 net.ifnames=0 biosdevname=0 rdinit=/init' \
  > "${WORK_DIR}/cmdline.txt"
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

python3 - <<'PY' "$EFI_OUT" "${OUT_DIR}/elektrine-${PROFILE}.manifest.json" "$PROFILE" "$KVER" "$SQUASHFS_BYTES"
import json, os, sys
efi_path, manifest_path, profile, kver, squashfs_bytes = sys.argv[1:6]
with open(efi_path + ".sha256", "r", encoding="utf-8") as fh:
    digest = fh.read().strip()
with open(manifest_path, "w", encoding="utf-8") as fh:
    json.dump(
        {
            "profile": profile,
            "kernel": kver,
            "size_bytes": os.path.getsize(efi_path),
            "squashfs_bytes": int(squashfs_bytes),
            "sha256": digest,
        },
        fh,
        indent=2,
        sort_keys=True,
    )
    fh.write("\n")
PY
