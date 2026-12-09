#!/usr/bin/env bash
# Elektrine Dedicated Node Measured Boot UKI bootstrapper.
#
# Validates the sealed role mask from /run/elektrine/node.env (unsealed by
# uki-seal on AMD SEV-SNP hosts), computes and verifies the canonical SHA-256
# role_mask_digest matching Elektrine.Compute.Catalog.role_mask_digest/2,
# generates and applies strict per-role nftables rules (blocking TCP 22
# unconditionally and blocking TCP 25 unless mta_relay is explicitly enabled),
# starts ONLY the systemd units for enabled roles, and posts signed boot
# attestation (with SEV-SNP REPORT_DATA binding) and periodic heartbeats.
#
# Zero SSH. Zero interactive shell. Fail-closed on unknown roles or digest
# mismatch. Source with NODE_BOOTSTRAP_LIB_ONLY=1 to unit-test pure functions.
set -euo pipefail

NODE_ENV_FILE="${NODE_ENV_FILE:-${NODE_ENV_PATH:-/run/elektrine/node.env}}"
NODE_CMDLINE_PATH="${NODE_CMDLINE_PATH:-/proc/cmdline}"
NODE_RUN_DIR="${NODE_RUN_DIR:-/run/elektrine}"
NODE_ROLE_MASK_FILE="${NODE_ROLE_MASK_FILE:-${NODE_RUN_DIR}/node-role-mask.sha256}"
NODE_REPORT_DATA_FILE="${NODE_REPORT_DATA_FILE:-${NODE_RUN_DIR}/sev-snp-report-data.hex}"
NODE_NFTABLES_CONF="${NODE_NFTABLES_CONF:-${NODE_RUN_DIR}/nftables-node.conf}"
NODE_ATTEST_KEY_PEM="${NODE_ATTEST_KEY_PEM:-${NODE_RUN_DIR}/attest-ed25519.pem}"
NODE_ROLE_ENV_DIR="${NODE_ROLE_ENV_DIR:-${NODE_RUN_DIR}/role-env}"
NODE_SEV_GUEST_DEV="${NODE_SEV_GUEST_DEV:-/dev/sev-guest}"
NODE_ATTESTATION_VERSION="dedicated-node-attest-v1"

# -- Pure Utilities (Bash 3.2 & 5.x Compatible) ------------------------------

_trim() {
  printf '%s' "$1" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

_trim_lower() {
  printf '%s' "$1" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | tr '[:upper:]' '[:lower:]'
}

_normalize_hostname() {
  printf '%s' "$1" \
    | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^\.*//' -e 's/\.*$//' \
    | tr '[:upper:]' '[:lower:]'
}

_sha256_hex_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 | awk '{print tolower($NF)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{print tolower($1)}'
  else
    echo "elektrine-node-bootstrap: ERROR no SHA-256 tool available" >&2
    return 1
  fi
}

normalize_bool() {
  local raw="${1:-}"
  case "$raw" in
    true|1|on) printf 'true' ;;
    *) printf 'false' ;;
  esac
}

role_enabled() {
  local roles_csv="$1"
  local target="$2"
  case ",${roles_csv}," in
    *",${target},"*) return 0 ;;
    *) return 1 ;;
  esac
}

is_allowed_api_url() {
  local raw="$1"
  local elektrine_re='^https://(api\.|origin\.)?elektrine\.com(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?#@!+,;=%-]*)?$'
  local octet='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
  local wg_cgnat_re="^https?://100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.${octet}\\.${octet}(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?#@!+,;=%-]*)?$"
  [[ "$raw" =~ $elektrine_re ]] && return 0
  [[ "$raw" =~ $wg_cgnat_re ]] && return 0
  return 1
}

# -- Role Validation & Canonical Digest --------------------------------------

# Strictly validates a comma-separated role list against Elektrine.Compute.Catalog
# allowlist and outputs the sorted, deduplicated canonical comma-separated list.
# Fails closed (non-zero) on empty lists, control chars, or any unknown role.
validate_roles() {
  local raw=""
  if [[ $# -gt 1 ]]; then
    local IFS=","
    raw="$*"
  else
    raw="${1:-}"
  fi

  if [[ "$raw" == *$'\n'* || "$raw" == *$'\r'* ]]; then
    echo "elektrine-node-bootstrap: ERROR role list contains control characters" >&2
    return 1
  fi

  local -a raw_parts=()
  local IFS=","
  read -r -a raw_parts <<< "$raw" || true

  local -a valid_roles=()
  local item norm
  for item in ${raw_parts[@]+"${raw_parts[@]}"}; do
    norm="$(_trim_lower "$item")"
    [[ -z "$norm" ]] && continue
    case "$norm" in
      maid_exit|mta_relay|edge_proxy|kt_witness|ohttp_relay)
        valid_roles+=("$norm")
        ;;
      *)
        echo "elektrine-node-bootstrap: ERROR unknown or disallowed role: ${norm}" >&2
        return 1
        ;;
    esac
  done

  if [[ "${#valid_roles[@]}" -eq 0 ]]; then
    echo "elektrine-node-bootstrap: ERROR no roles enabled" >&2
    return 1
  fi

  local sorted_lines
  sorted_lines="$(printf '%s\n' "${valid_roles[@]}" | LC_ALL=C sort -u)"

  local result=""
  while IFS= read -r item; do
    [[ -z "$item" ]] && continue
    if [[ -z "$result" ]]; then
      result="$item"
    else
      result="${result},${item}"
    fi
  done <<< "$sorted_lines"

  printf '%s\n' "$result"
}

# Computes SHA-256 hex matching Elektrine.Compute.Catalog.role_mask_digest/2
# bit-for-bit:
#   "elektrine-node-roles-v1:<sorted_unique_lower_csv>:rspamd=<true|false>"
compute_role_mask_digest() {
  local roles_csv="${1:-}"
  local rspamd_raw="${2:-false}"

  if [[ "$roles_csv" == *$'\n'* || "$roles_csv" == *$'\r'* ]]; then
    echo "elektrine-node-bootstrap: ERROR role list contains control characters" >&2
    return 1
  fi

  local -a raw_parts=()
  local IFS=","
  read -r -a raw_parts <<< "$roles_csv" || true

  local -a clean_roles=()
  local item norm
  for item in ${raw_parts[@]+"${raw_parts[@]}"}; do
    norm="$(_trim_lower "$item")"
    [[ -z "$norm" ]] && continue
    clean_roles+=("$norm")
  done

  local sorted_csv=""
  if [[ "${#clean_roles[@]}" -gt 0 ]]; then
    local sorted_lines
    sorted_lines="$(printf '%s\n' "${clean_roles[@]}" | LC_ALL=C sort -u)"
    while IFS= read -r item; do
      [[ -z "$item" ]] && continue
      if [[ -z "$sorted_csv" ]]; then
        sorted_csv="$item"
      else
        sorted_csv="${sorted_csv},${item}"
      fi
    done <<< "$sorted_lines"
  fi

  local rspamd_bool
  rspamd_bool="$(normalize_bool "$rspamd_raw")"

  local canonical="elektrine-node-roles-v1:${sorted_csv}:rspamd=${rspamd_bool}"
  printf '%s' "$canonical" | _sha256_hex_stdin
}

# Computes the exact 64-byte AMD SEV-SNP REPORT_DATA (128 lowercase hex chars)
# matching Elektrine.Compute.expected_sev_snp_report_data/4 bit-for-bit.
compute_sev_snp_report_data_hex() {
  local pub_b64="${1:?missing public key base64}"
  local hostname="${2:?missing hostname}"
  local boot_id="${3:?missing boot_id}"
  local role_mask_digest="${4:?missing role_mask_digest}"

  python3 - "$pub_b64" "$hostname" "$boot_id" "$role_mask_digest" <<'PY'
import hashlib
import sys

pub_b64, hostname, boot_id, role_mask_digest = sys.argv[1:5]
norm_host = hostname.strip().strip(".").lower()
binding = (
    b"elektrine-dedicated-node-sev-snp-v1\x00"
    + pub_b64.strip().encode("utf-8")
    + b"\x00"
    + norm_host.encode("utf-8")
    + b"\x00"
    + boot_id.strip().encode("utf-8")
    + b"\x00"
    + role_mask_digest.strip().lower().encode("utf-8")
)
print(hashlib.sha512(binding).hexdigest())
PY
}

# -- Role-Scoped nftables Generator ------------------------------------------

_join_unique_ports() {
  if [[ $# -eq 0 ]]; then
    return 0
  fi
  local sorted_ports
  sorted_ports="$(printf '%s\n' "$@" | LC_ALL=C sort -nu)"
  local out="" p
  while IFS= read -r p; do
    [[ -z "$p" ]] && continue
    if [[ -z "$out" ]]; then
      out="$p"
    else
      out="${out}, ${p}"
    fi
  done <<< "$sorted_ports"
  printf '%s' "$out"
}

# Renders strict per-role nftables rules to stdout.
#   $1: comma-separated role list (validated fail-closed)
#   $2: optional public network interface (default: eth0)
render_nftables_rules() {
  local raw_roles="${1:-}"
  local iface="${2:-eth0}"

  local roles
  roles="$(validate_roles "$raw_roles")" || return 1

  if [[ ! "$iface" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]]; then
    echo "elektrine-node-bootstrap: ERROR invalid network interface: ${iface}" >&2
    return 1
  fi

  local has_maid=0 has_mta=0 has_edge=0 has_kt=0 has_ohttp=0
  role_enabled "$roles" "maid_exit" && has_maid=1
  role_enabled "$roles" "mta_relay" && has_mta=1
  role_enabled "$roles" "edge_proxy" && has_edge=1
  role_enabled "$roles" "kt_witness" && has_kt=1
  role_enabled "$roles" "ohttp_relay" && has_ohttp=1

  local -a tcp_ports=()
  local -a udp_ports=()

  if [[ "$has_mta" -eq 1 ]]; then
    tcp_ports+=(25 465 587)
  fi

  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
    tcp_ports+=(80 443)
    udp_ports+=(443)
  fi

  if [[ "$has_maid" -eq 1 ]]; then
    udp_ports+=(51820)
    if [[ "$has_edge" -eq 0 ]]; then
      tcp_ports+=(443)
    fi
  fi

  if [[ "$has_kt" -eq 1 ]]; then
    tcp_ports+=(8443)
  fi

  local tcp_set=""
  local udp_set=""
  if [[ "${#tcp_ports[@]}" -gt 0 ]]; then
    tcp_set="$(_join_unique_ports "${tcp_ports[@]}")"
  fi
  if [[ "${#udp_ports[@]}" -gt 0 ]]; then
    udp_set="$(_join_unique_ports "${udp_ports[@]}")"
  fi

  cat <<EOF
#!/usr/sbin/nft -f
# Elektrine Dedicated Node role-scoped firewall (sealed Measured Boot UKI).
# Active roles: ${roles}
# Public interface: ${iface}

table inet elektrine_guard
flush table inet elektrine_guard

table inet elektrine_guard {
EOF

  if [[ "$has_mta" -eq 1 ]]; then
    cat <<'EOF'
  set mail_meter_v4 { type ipv4_addr; flags dynamic; timeout 30s; }
  set mail_meter_v6 { type ipv6_addr; flags dynamic; timeout 30s; }

EOF
  fi

  cat <<'EOF'
  chain tcp_sanity {
    tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop
    tcp flags & (syn|fin|rst|psh|ack|urg) == (fin|syn|rst|psh|ack|urg) counter drop
    tcp flags & (syn|fin) == (syn|fin) counter drop
    tcp flags & (syn|rst) == (syn|rst) counter drop
    tcp flags != syn / fin,syn,rst,ack ct state new counter drop
  }

  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
EOF

  if [[ "$has_mta" -eq 1 ]]; then
    cat <<'EOF'
    # mta_relay loopback admin sockets (127.0.0.1 only)
    iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 tcp dport { 18080, 18081 } accept
EOF
  fi

  cat <<'EOF'
    ct state invalid counter drop
    ct state established,related accept
    # Sealed UKI invariant: SSH (TCP 22) is unconditionally closed.
    tcp dport 22 counter drop
EOF

  if [[ "$has_mta" -eq 0 ]]; then
    cat <<'EOF'
    # mta_relay disabled: inbound SMTP (TCP 25) is closed.
    tcp dport 25 counter drop
EOF
  fi

  cat <<'EOF'
    meta l4proto tcp jump tcp_sanity
    ip protocol icmp icmp type echo-request limit rate over 20/second burst 40 packets counter drop
    ip6 nexthdr ipv6-icmp icmpv6 type echo-request limit rate over 20/second burst 40 packets counter drop
    meta l4proto { icmp, ipv6-icmp } accept
EOF

  if [[ "$has_mta" -eq 1 ]]; then
    cat <<'EOF'
    ip protocol tcp tcp dport 25 update @mail_meter_v4 { ip saddr & 255.255.255.0 limit rate over 60/minute burst 90 packets } counter drop
    ip6 nexthdr tcp tcp dport 25 update @mail_meter_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 60/minute burst 90 packets } counter drop
EOF
  fi

  if [[ "$has_maid" -eq 1 && "$has_edge" -eq 1 ]]; then
    cat <<'EOF'
    # maid_exit + edge_proxy: elektrine-edge owns TCP 443 (SNI-muxes VLESS); maid_exit uses UDP 51820.
EOF
  fi

  if [[ -n "$tcp_set" ]]; then
    printf '    iifname "%s" tcp dport { %s } accept\n' "$iface" "$tcp_set"
  fi

  if [[ -n "$udp_set" ]]; then
    printf '    iifname "%s" udp dport { %s } accept\n' "$iface" "$udp_set"
  fi

  cat <<'EOF'
    counter drop
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state invalid counter drop
    ct state established,related accept
EOF

  if [[ "$has_mta" -eq 0 ]]; then
    cat <<'EOF'
    # Anti-spam hard firewall: block forwarded SMTP (TCP 25) when mta_relay is disabled.
    tcp dport 25 counter drop
EOF
  fi

  if [[ "$has_maid" -eq 1 ]]; then
    printf '    iifname "wg*" oifname "%s" accept\n' "$iface"
  fi

  cat <<'EOF'
    counter drop
  }

  chain output {
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    ct state invalid counter drop
EOF

  if [[ "$has_mta" -eq 1 ]]; then
    cat <<'EOF'
    # mta_relay enabled: permit outbound SMTP (TCP 25, 465, 587).
    tcp dport { 25, 465, 587 } accept
EOF
  else
    cat <<'EOF'
    # Anti-spam hard firewall: block ALL outbound SMTP (TCP 25) unless mta_relay is enabled.
    tcp dport 25 counter drop
EOF
  fi

  cat <<'EOF'
  }
}
EOF
}

# -- Systemd Unit Selection --------------------------------------------------

# Outputs the exact ordered list of systemd units to start for the enabled role
# set and rspamd flag. Non-selected roles remain disabled and stopped.
resolve_role_units() {
  local raw_roles="${1:-}"
  local rspamd_raw="${2:-false}"

  local roles
  roles="$(validate_roles "$raw_roles")" || return 1

  local rspamd_bool
  rspamd_bool="$(normalize_bool "$rspamd_raw")"

  local -a units=()
  local has_edge=0 has_ohttp=0
  role_enabled "$roles" "edge_proxy" && has_edge=1
  role_enabled "$roles" "ohttp_relay" && has_ohttp=1

  if role_enabled "$roles" "mta_relay"; then
    if [[ "$rspamd_bool" == "true" ]]; then
      units+=(elektrine-rspamd.service)
    fi
    units+=(elektrine-mta-outbound.service elektrine-mta-inbound.service)
  fi

  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
    units+=(caddy.service elektrine-edge.service elektrine-edge-export-ech.timer)
    if [[ "$has_edge" -eq 1 ]]; then
      units+=(elektrine-edge-caddy-reload.path elektrine-edge-seal-caddy-cache.timer elektrine-edge-ingress.service)
    fi
  fi

  if role_enabled "$roles" "maid_exit"; then
    units+=(elektrine-maid-agent.service)
  fi

  if role_enabled "$roles" "kt_witness"; then
    units+=(elektrine-kt-witness.service)
  fi

  local u
  for u in ${units[@]+"${units[@]}"}; do
    printf '%s\n' "$u"
  done
}

# -- Attestation & Heartbeat Payload Builders --------------------------------

# Builds and Ed25519-signs a dedicated-node-attest-v1 JSON payload matching
# Elektrine.Compute.record_node_attestation/3 and Elektrine.Compute.sign_attestation/3
# bit-for-bit, binding role_mask_digest into both the signed measurements and
# AMD SEV-SNP REPORT_DATA (/dev/sev-guest SNP_GET_REPORT when present).
#
#   $1: hostname (fallback: $NODE_HOSTNAME)
#   $2: roles CSV (fallback: $NODE_ROLES)
#   $3: rspamd_enabled (fallback: $NODE_RSPAMD_ENABLED or false)
build_attestation_metadata() {
  local raw_hostname="${1:-${NODE_HOSTNAME:-}}"
  local raw_roles="${2:-${NODE_ROLES:-}}"
  local raw_rspamd="${3:-${NODE_RSPAMD_ENABLED:-false}}"

  local norm_roles
  norm_roles="$(validate_roles "$raw_roles")" || return 1

  local hostname
  hostname="$(_normalize_hostname "$raw_hostname")"
  if [[ -z "$hostname" || ! "$hostname" =~ ^[a-z0-9.-]{3,253}$ ]]; then
    echo "elektrine-node-bootstrap: ERROR invalid hostname for attestation: ${raw_hostname}" >&2
    return 1
  fi

  # Effective rspamd matches Catalog.quote/1: enabled only when mta_relay is active.
  local effective_rspamd="false"
  if [[ "$(normalize_bool "$raw_rspamd")" == "true" ]] && role_enabled "$norm_roles" "mta_relay"; then
    effective_rspamd="true"
  fi

  local role_mask_digest
  role_mask_digest="$(compute_role_mask_digest "$norm_roles" "$effective_rspamd")" || return 1

  local key_pem="${NODE_ATTEST_KEY_PEM:-}"
  local ephemeral_tmp=""
  if [[ -z "$key_pem" || ( ! -f "$key_pem" && ! -w "$(dirname "$key_pem")" ) ]]; then
    ephemeral_tmp="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-attest-key.XXXXXX")"
    chmod 0700 "$ephemeral_tmp"
    key_pem="${ephemeral_tmp}/attest-ed25519.pem"
  fi

  if [[ ! -f "$key_pem" ]]; then
    umask 077
    openssl genpkey -algorithm ED25519 -out "$key_pem" >/dev/null 2>&1
    chmod 0600 "$key_pem"
  fi

  local boot_id="${NODE_BOOT_ID:-}"
  if [[ -z "$boot_id" ]]; then
    if [[ -r /proc/sys/kernel/random/boot_id ]]; then
      boot_id="$(tr -d '[:space:]' < /proc/sys/kernel/random/boot_id)"
    else
      boot_id="$(python3 -c 'import uuid; print(uuid.uuid4())')"
    fi
  fi

  local kernel_release="${NODE_KERNEL_RELEASE:-$(uname -r)}"
  local now_iso
  now_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  local booted_at="${NODE_BOOTED_AT:-$now_iso}"
  local attested_at="${NODE_ATTESTED_AT:-$now_iso}"

  local binary_sha256="${NODE_BINARY_SHA256:-}"
  if [[ -z "$binary_sha256" ]]; then
    local self_target="${BASH_SOURCE[0]}"
    if [[ -f /usr/local/bin/uki-seal ]]; then
      self_target="/usr/local/bin/uki-seal"
    fi
    binary_sha256="$(_sha256_hex_stdin < "$self_target")"
  fi

  local swap_bytes="${NODE_SWAP_BYTES:-}"
  if [[ -z "$swap_bytes" ]]; then
    if [[ -r /proc/meminfo ]]; then
      local swap_kb
      swap_kb="$(awk '/^SwapTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
      swap_bytes="$(( ${swap_kb:-0} * 1024 ))"
    else
      swap_bytes="0"
    fi
  fi

  local onion_address="${NODE_ONION_ADDRESS:-}"

  local ech_cfg="${NODE_ECH_CONFIG_LIST_B64:-}"
  if [[ -z "$ech_cfg" && -r /run/elektrine-edge/ech-config-list.b64 ]]; then
    ech_cfg="$(tr -d '[:space:]' < /run/elektrine-edge/ech-config-list.b64)"
  fi

  local ohttp_cfg="${NODE_OHTTP_KEY_CONFIG_B64:-}"
  if [[ -z "$ohttp_cfg" && -r /run/elektrine-edge/ohttp-key-config.b64 ]]; then
    ohttp_cfg="$(tr -d '[:space:]' < /run/elektrine-edge/ohttp-key-config.b64)"
  fi

  local wg_pubkey="${NODE_WG_PUBLIC_KEY:-}"
  local kt_pubkey="${NODE_KT_WITNESS_PUBLIC_KEY:-}"
  local sev_report="${NODE_SEV_SNP_REPORT_B64:-}"

  local proc_mounts_file="${NODE_PROC_MOUNTS_FILE:-/proc/mounts}"
  local readonly_root="${NODE_READONLY_ROOT:-}"
  if [[ -z "$readonly_root" ]]; then
    readonly_root="false"
    if [[ -r "$proc_mounts_file" ]]; then
      readonly_root="$(
        awk '
          $2 == "/" {
            last_fs = $3
            last_opts = $4
          }
          END {
            if (last_fs == "") { print "false"; exit }
            n = split(last_opts, opts, ",")
            for (i = 1; i <= n; i++) {
              if (opts[i] == "ro") { print "true"; exit }
            }
            if (last_fs == "overlay" && last_opts ~ /upperdir=\/(newroot\/)?(run|\.uki)\//) {
              print "true"; exit
            }
            print "false"
          }
        ' "$proc_mounts_file" 2>/dev/null || echo "false"
      )"
    fi
  fi

  local rlimit_core_zero="${NODE_RLIMIT_CORE_ZERO:-}"
  if [[ -z "$rlimit_core_zero" ]]; then
    ulimit -c 0 2>/dev/null || true
    if [[ "$(ulimit -c 2>/dev/null || echo "")" == "0" ]]; then
      rlimit_core_zero="true"
    else
      rlimit_core_zero="false"
    fi
  fi

  local ram_only="${NODE_RAM_ONLY:-}"
  if [[ -z "$ram_only" ]]; then
    local has_rw_block="false"
    if [[ -r "$proc_mounts_file" ]]; then
      has_rw_block="$(
        awk '
          $1 ~ /^\/dev\/(sd|vd|nvme|mmcblk|xvd|mapper\/|dm-|md)/ {
            is_ro = 0
            n = split($4, opts, ",")
            for (i = 1; i <= n; i++) if (opts[i] == "ro") is_ro = 1
            if (!is_ro) { print "true"; exit }
          }
          END { if (!seen) {} }
        ' "$proc_mounts_file" 2>/dev/null || echo ""
      )"
      [[ -z "$has_rw_block" ]] && has_rw_block="false"
    else
      has_rw_block="true"
    fi
    if [[ "$readonly_root" == "true" && "$swap_bytes" == "0" && "$has_rw_block" == "false" ]]; then
      ram_only="true"
    else
      ram_only="false"
    fi
  fi

  # Managed UKI services (elektrine-edge, mta-*, maid-node, kt-witness) run with
  # mlockall(MCL_CURRENT | MCL_FUTURE) in a zero-swap RAM-only rootfs. Honor an
  # explicit NODE_MLOCKALL_ACTIVE override, otherwise report true on verified
  # RAM-only UKI roots and false on writable-disk / swap-enabled hosts.
  local mlockall_active=""
  if [[ -n "${NODE_MLOCKALL_ACTIVE:-}" ]]; then
    mlockall_active="$(normalize_bool "$NODE_MLOCKALL_ACTIVE")"
  elif [[ "$ram_only" == "true" ]]; then
    mlockall_active="true"
  else
    mlockall_active="false"
  fi

  local json_out
  json_out="$(
    NODE_ATT_VERSION="$NODE_ATTESTATION_VERSION" \
    NODE_ATT_HOSTNAME="$hostname" \
    NODE_ATT_ROLE_MASK_DIGEST="$role_mask_digest" \
    NODE_ATT_BOOT_ID="$boot_id" \
    NODE_ATT_KERNEL_RELEASE="$kernel_release" \
    NODE_ATT_BINARY_SHA256="$binary_sha256" \
    NODE_ATT_BOOTED_AT="$booted_at" \
    NODE_ATT_ATTESTED_AT="$attested_at" \
    NODE_ATT_SWAP_BYTES="$swap_bytes" \
    NODE_ATT_RAM_ONLY="$ram_only" \
    NODE_ATT_READONLY_ROOT="$readonly_root" \
    NODE_ATT_MLOCKALL_ACTIVE="$mlockall_active" \
    NODE_ATT_RLIMIT_CORE_ZERO="$rlimit_core_zero" \
    NODE_ATT_KEY_PEM="$key_pem" \
    NODE_ATT_SEV_GUEST_DEV="$NODE_SEV_GUEST_DEV" \
    NODE_ATT_SEV_REPORT_B64="$sev_report" \
    NODE_ATT_ONION="$onion_address" \
    NODE_ATT_WG_PUBKEY="$wg_pubkey" \
    NODE_ATT_KT_PUBKEY="$kt_pubkey" \
    NODE_ATT_ECH_CFG="$ech_cfg" \
    NODE_ATT_OHTTP_CFG="$ohttp_cfg" \
    NODE_ATT_REPORT_DATA_OUT="${NODE_ATT_WRITE_REPORT_DATA:-}" \
    python3 - <<'PY'
import base64
import ctypes
import fcntl
import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import tempfile

SNP_GET_REPORT = 0xC0205300
SEV_SNP_REPORT_BYTES = 1184
SEV_SNP_RESP_HEADER_BYTES = 32


class SnpReportReq(ctypes.Structure):
    _fields_ = [
        ("user_data", ctypes.c_ubyte * 64),
        ("vmpl", ctypes.c_uint32),
        ("rsvd", ctypes.c_ubyte * 28),
    ]


class SnpReportResp(ctypes.Structure):
    _fields_ = [("data", ctypes.c_ubyte * 4000)]


class SnpGuestRequestIoctl(ctypes.Structure):
    _fields_ = [
        ("msg_version", ctypes.c_uint8),
        ("req_data", ctypes.c_uint64),
        ("resp_data", ctypes.c_uint64),
        ("exitinfo2", ctypes.c_uint64),
    ]


def to_bool(val: str) -> bool:
    return val.strip().lower() in ("true", "1", "on")


def fetch_sev_snp_report(dev_path: str, report_data: bytes):
    if len(report_data) != 64:
        return None
    try:
        st = os.stat(dev_path)
    except OSError:
        return None
    if not stat.S_ISCHR(st.st_mode):
        return None

    req = SnpReportReq()
    for idx, b in enumerate(report_data):
        req.user_data[idx] = b
    req.vmpl = 0
    resp = SnpReportResp()
    ioctl_arg = SnpGuestRequestIoctl(
        msg_version=1,
        req_data=ctypes.addressof(req),
        resp_data=ctypes.addressof(resp),
        exitinfo2=0,
    )

    try:
        with open(dev_path, "rb+", buffering=0) as fh:
            fcntl.ioctl(fh.fileno(), SNP_GET_REPORT, ioctl_arg, True)
    except OSError:
        return None

    raw_resp = bytes(resp.data)
    status, report_size = struct.unpack_from("<II", raw_resp, 0)
    if status != 0 or report_size != SEV_SNP_REPORT_BYTES:
        return None
    report = raw_resp[SEV_SNP_RESP_HEADER_BYTES : SEV_SNP_RESP_HEADER_BYTES + SEV_SNP_REPORT_BYTES]
    return base64.b64encode(report).decode("ascii")


def canonical_value(val) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    return str(val)


version = os.environ["NODE_ATT_VERSION"]
hostname = os.environ["NODE_ATT_HOSTNAME"]
role_mask_digest = os.environ["NODE_ATT_ROLE_MASK_DIGEST"].lower()
boot_id = os.environ["NODE_ATT_BOOT_ID"]
key_pem = os.environ["NODE_ATT_KEY_PEM"]

der = subprocess.check_output(
    ["openssl", "pkey", "-in", key_pem, "-pubout", "-outform", "DER"],
    stderr=subprocess.DEVNULL,
)
if len(der) < 32:
    raise SystemExit("invalid Ed25519 DER public key")
pub_raw = der[-32:]
pub_b64 = base64.b64encode(pub_raw).decode("ascii")

binding = (
    b"elektrine-dedicated-node-sev-snp-v1\x00"
    + pub_b64.encode("utf-8")
    + b"\x00"
    + hostname.encode("utf-8")
    + b"\x00"
    + boot_id.encode("utf-8")
    + b"\x00"
    + role_mask_digest.encode("utf-8")
)
report_data = hashlib.sha512(binding).digest()

rd_out_path = os.environ.get("NODE_ATT_REPORT_DATA_OUT", "").strip()
if rd_out_path:
    tmp_rd = rd_out_path + ".tmp"
    with open(tmp_rd, "w", encoding="utf-8") as fh:
        fh.write(report_data.hex() + "\n")
    os.chmod(tmp_rd, 0o644)
    os.replace(tmp_rd, rd_out_path)

sev_report = os.environ.get("NODE_ATT_SEV_REPORT_B64", "").strip()
if not sev_report:
    hw_report = fetch_sev_snp_report(os.environ["NODE_ATT_SEV_GUEST_DEV"], report_data)
    if hw_report:
        sev_report = hw_report

measurements = {
    "hostname": hostname,
    "role_mask_digest": role_mask_digest,
    "ram_only": to_bool(os.environ["NODE_ATT_RAM_ONLY"]),
    "readonly_root": to_bool(os.environ["NODE_ATT_READONLY_ROOT"]),
    "mlockall_active": to_bool(os.environ["NODE_ATT_MLOCKALL_ACTIVE"]),
    "rlimit_core_zero": to_bool(os.environ["NODE_ATT_RLIMIT_CORE_ZERO"]),
    "swap_bytes": max(0, int(os.environ["NODE_ATT_SWAP_BYTES"])),
    "boot_id": boot_id,
    "kernel_release": os.environ["NODE_ATT_KERNEL_RELEASE"].strip(),
    "binary_sha256": os.environ["NODE_ATT_BINARY_SHA256"].strip().lower(),
    "booted_at": os.environ["NODE_ATT_BOOTED_AT"].strip(),
    "attested_at": os.environ["NODE_ATT_ATTESTED_AT"].strip(),
}

if sev_report:
    measurements["sev_snp_report"] = sev_report

onion = os.environ.get("NODE_ATT_ONION", "").strip().lower()
if onion and re.fullmatch(r"[a-z2-7]{56}\.onion", onion):
    measurements["onion_address"] = onion

wg_pub = os.environ.get("NODE_ATT_WG_PUBKEY", "").strip()
if wg_pub:
    measurements["wg_public_key"] = wg_pub

kt_pub = os.environ.get("NODE_ATT_KT_PUBKEY", "").strip()
if kt_pub:
    measurements["kt_witness_public_key"] = kt_pub

ech_cfg = os.environ.get("NODE_ATT_ECH_CFG", "").strip()
if ech_cfg:
    measurements["ech_config_list_b64"] = ech_cfg
    measurements["ech_sha256"] = hashlib.sha256(ech_cfg.encode("utf-8")).hexdigest()

ohttp_cfg = os.environ.get("NODE_ATT_OHTTP_CFG", "").strip()
if ohttp_cfg:
    measurements["ohttp_key_config_b64"] = ohttp_cfg
    measurements["ohttp_sha256"] = hashlib.sha256(ohttp_cfg.encode("utf-8")).hexdigest()

lines = [
    f"{k}={canonical_value(measurements[k])}"
    for k in sorted(measurements.keys())
    if measurements[k] is not None and not isinstance(measurements[k], dict)
]
canonical = f"{version}\n" + "\n".join(lines) + "\n"

with tempfile.TemporaryDirectory(prefix="elektrine-sign-") as sdir:
    msg_path = os.path.join(sdir, "payload.txt")
    sig_path = os.path.join(sdir, "sig.bin")
    with open(msg_path, "wb") as fh:
        fh.write(canonical.encode("utf-8"))
    subprocess.check_call(
        ["openssl", "pkeyutl", "-sign", "-inkey", key_pem, "-rawin", "-in", msg_path, "-out", sig_path],
        stderr=subprocess.DEVNULL,
    )
    with open(sig_path, "rb") as fh:
        sig_raw = fh.read()

payload = {
    "version": version,
    "public_key": pub_b64,
    "signature": base64.b64encode(sig_raw).decode("ascii"),
    "measurements": measurements,
}
print(json.dumps(payload, sort_keys=True))
PY
  )"

  if [[ -n "$ephemeral_tmp" && -d "$ephemeral_tmp" ]]; then
    rm -rf "$ephemeral_tmp" || true
  fi

  printf '%s\n' "$json_out"
}

build_heartbeat_payload() {
  local raw_roles="${1:-${NODE_ROLES:-}}"
  local role_mask_digest="${2:-}"

  local norm_roles
  norm_roles="$(validate_roles "$raw_roles")" || return 1

  if [[ -z "$role_mask_digest" && -r "$NODE_ROLE_MASK_FILE" ]]; then
    role_mask_digest="$(tr -d '[:space:]' < "$NODE_ROLE_MASK_FILE")"
  fi

  local onion_address="${NODE_ONION_ADDRESS:-}"

  local ech_cfg="${NODE_ECH_CONFIG_LIST_B64:-}"
  if [[ -z "$ech_cfg" && -r /run/elektrine-edge/ech-config-list.b64 ]]; then
    ech_cfg="$(tr -d '[:space:]' < /run/elektrine-edge/ech-config-list.b64)"
  fi

  local ohttp_cfg="${NODE_OHTTP_KEY_CONFIG_B64:-}"
  if [[ -z "$ohttp_cfg" && -r /run/elektrine-edge/ohttp-key-config.b64 ]]; then
    ohttp_cfg="$(tr -d '[:space:]' < /run/elektrine-edge/ohttp-key-config.b64)"
  fi

  local uptime_secs="0"
  if [[ -r /proc/uptime ]]; then
    uptime_secs="$(awk '{printf "%d", $1}' /proc/uptime 2>/dev/null || echo 0)"
  fi

  NODE_HB_ROLES="$norm_roles" \
  NODE_HB_DIGEST="$role_mask_digest" \
  NODE_HB_UPTIME="$uptime_secs" \
  NODE_HB_ONION="$onion_address" \
  NODE_HB_ECH="$ech_cfg" \
  NODE_HB_OHTTP="$ohttp_cfg" \
  python3 - <<'PY'
import json
import os
import re

metrics = {
    "roles": os.environ["NODE_HB_ROLES"],
    "uptime_secs": int(os.environ.get("NODE_HB_UPTIME") or 0),
}
digest = os.environ.get("NODE_HB_DIGEST", "").strip().lower()
if re.fullmatch(r"[0-9a-f]{64}", digest):
    metrics["role_mask_digest"] = digest

payload = {"metrics": metrics}

onion = os.environ.get("NODE_HB_ONION", "").strip().lower()
if onion and re.fullmatch(r"[a-z2-7]{56}\.onion", onion):
    payload["onion_address"] = onion

ech = os.environ.get("NODE_HB_ECH", "").strip()
if ech:
    payload["ech_config_list_b64"] = ech

ohttp = os.environ.get("NODE_HB_OHTTP", "").strip()
if ohttp:
    payload["ohttp_key_config_b64"] = ohttp

print(json.dumps(payload, sort_keys=True))
PY
}

# -- Sealed node.env Loader --------------------------------------------------

# Fetches one-time node.env into RAM tmpfs using kernel cmdline parameters
# (`elektrine.node_id`, `elektrine.bootstrap_token`, `elektrine.control_plane`)
# when no pre-sealed node.env exists yet.
bootstrap_node_env_from_cmdline() {
  local env_file="${1:-${NODE_ENV_PATH:-$NODE_ENV_FILE}}"
  local cmdline_path="${2:-${NODE_CMDLINE_PATH:-/proc/cmdline}}"

  if [[ -L "$env_file" ]]; then
    echo "elektrine-node-bootstrap: ERROR refusing symlink node env destination at ${env_file}" >&2
    return 1
  fi
  if [[ ! -r "$cmdline_path" ]]; then
    echo "elektrine-node-bootstrap: ERROR cannot read kernel cmdline at ${cmdline_path}" >&2
    return 1
  fi

  local node_id=""
  local bootstrap_token=""
  local control_plane=""
  local token
  while IFS= read -r token; do
    [[ -z "$token" ]] && continue
    case "$token" in
      elektrine.node_id=*)
        node_id="${token#elektrine.node_id=}"
        ;;
      elektrine.bootstrap_token=*)
        bootstrap_token="${token#elektrine.bootstrap_token=}"
        ;;
      elektrine.control_plane=*)
        control_plane="${token#elektrine.control_plane=}"
        ;;
    esac
  done < <(tr ' \t\r\n' '\n' < "$cmdline_path")

  local node_id_re='^nod_[0-9a-f]{8,32}$'
  if [[ -z "$node_id" || ! "$node_id" =~ $node_id_re ]]; then
    echo "elektrine-node-bootstrap: ERROR missing or invalid elektrine.node_id in ${cmdline_path}" >&2
    return 1
  fi

  local token_re='^[A-Za-z0-9._~+/=-]{8,255}$'
  if [[ -z "$bootstrap_token" || ! "$bootstrap_token" =~ $token_re ]]; then
    echo "elektrine-node-bootstrap: ERROR missing or invalid elektrine.bootstrap_token in ${cmdline_path}" >&2
    return 1
  fi

  control_plane="${control_plane%/}"
  local https_re='^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
  local loopback_re='^http://127\.0\.0\.1(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
  if [[ -z "$control_plane" ]] || { [[ ! "$control_plane" =~ $https_re ]] && [[ ! "$control_plane" =~ $loopback_re ]]; }; then
    echo "elektrine-node-bootstrap: ERROR missing or disallowed elektrine.control_plane: ${control_plane}" >&2
    return 1
  fi

  local endpoint="${control_plane}/api/compute/nodes/${node_id}/bootstrap"
  local max_attempts="${NODE_BOOTSTRAP_MAX_ATTEMPTS:-5}"
  local attempt=1
  local delay=2
  local node_env=""
  local rc=0

  while [[ "$attempt" -le "$max_attempts" ]]; do
    rc=0
    node_env="$(
      NODE_BOOT_ENDPOINT="$endpoint" \
      NODE_BOOT_TOKEN="$bootstrap_token" \
      python3 - <<'PY'
import json
import os
import sys
import urllib.error
import urllib.request

endpoint = os.environ["NODE_BOOT_ENDPOINT"]
token = os.environ["NODE_BOOT_TOKEN"]

req = urllib.request.Request(
    endpoint,
    data=b"{}",
    method="POST",
    headers={
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "elektrine-node-bootstrap/1",
    },
)

try:
    with urllib.request.urlopen(req, timeout=20) as resp:
        status = getattr(resp, "status", 200)
        body = resp.read().decode("utf-8")
except urllib.error.HTTPError as exc:
    sys.stderr.write(f"bootstrap HTTP {exc.code}\n")
    sys.exit(2 if 400 <= exc.code < 500 else 1)
except Exception as exc:
    sys.stderr.write(f"bootstrap request failed: {exc}\n")
    sys.exit(1)

if not (200 <= status < 300):
    sys.stderr.write(f"bootstrap unexpected status {status}\n")
    sys.exit(1)

try:
    data = json.loads(body)
except Exception as exc:
    sys.stderr.write(f"bootstrap invalid JSON: {exc}\n")
    sys.exit(2)

if not isinstance(data, dict) or data.get("ok") is False:
    sys.stderr.write("bootstrap response rejected\n")
    sys.exit(2)

node_env = data.get("node_env")
if not isinstance(node_env, str) or not node_env.strip() or "\x00" in node_env:
    sys.stderr.write("bootstrap response missing valid node_env\n")
    sys.exit(2)

sys.stdout.write(node_env.rstrip("\r\n"))
PY
    )" || rc=$?

    if [[ "$rc" -eq 0 && -n "$node_env" ]]; then
      _write_atomic "$env_file" 0600 "$node_env"
      echo "elektrine-node-bootstrap: bootstrapped ${env_file} from ${control_plane} for ${node_id}"
      return 0
    fi

    if [[ "$rc" -eq 2 || "$attempt" -ge "$max_attempts" ]]; then
      echo "elektrine-node-bootstrap: ERROR cmdline bootstrap failed for ${node_id} (attempt ${attempt}/${max_attempts})" >&2
      return 1
    fi

    echo "elektrine-node-bootstrap: cmdline bootstrap attempt ${attempt}/${max_attempts} failed; retrying in ${delay}s" >&2
    sleep "$delay"
    delay=$(( delay * 2 ))
    attempt=$(( attempt + 1 ))
  done

  return 1
}

load_node_env() {
  local env_file="${1:-${NODE_ENV_PATH:-$NODE_ENV_FILE}}"

  if [[ -L "$env_file" ]]; then
    echo "elektrine-node-bootstrap: ERROR refusing symlink node env at ${env_file}" >&2
    return 1
  fi
  if [[ ! -f "$env_file" ]]; then
    echo "elektrine-node-bootstrap: ERROR missing sealed node config at ${env_file}" >&2
    return 1
  fi

  NODE_PUBLIC_ID=""
  NODE_HOSTNAME=""
  NODE_ROLES=""
  NODE_RSPAMD_ENABLED="false"
  NODE_API_KEY=""
  NODE_WEBHOOK_SECRET=""
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_CONTROL_PLANE_URL=""
  NODE_CONTROL_PLANE_HOST=""
  NODE_ROLE_MASK_DIGEST=""
  NODE_CUSTOM_DOMAIN=""
  NODE_PUBLIC_IFACE="eth0"
  NODE_HEARTBEAT_INTERVAL_SECS="60"
  NODE_MLOCKALL_ACTIVE=""
  EDGE_SITE_HMAC_SECRET=""
  EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=""
  EDGE_OHTTP_GATEWAY_URL=""
  MAID_FLEET_REGISTRATION_KEY=""
  KT_WITNESS_LOG_ORIGIN=""
  KT_WITNESS_LOG_PUBKEY=""
  KT_WITNESS_LOGS=""

  local dq_re='^"(.*)"$'
  local sq_re="^'(.*)'$"
  local kt_logs_re='^[A-Za-z0-9._/-]+\|[A-Za-z0-9+/=]+(;[A-Za-z0-9._/-]+\|[A-Za-z0-9+/=]+)*$'
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    if [[ ! "$line" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then
      echo "elektrine-node-bootstrap: ERROR malformed line in ${env_file}" >&2
      return 1
    fi
    key="${line%%=*}"
    val="${line#*=}"

    if [[ "$val" =~ $dq_re ]]; then
      val="${BASH_REMATCH[1]}"
    elif [[ "$val" =~ $sq_re ]]; then
      val="${BASH_REMATCH[1]}"
    fi

    if [[ "$key" == "KT_WITNESS_LOGS" ]]; then
      if [[ -n "$val" && ! "$val" =~ $kt_logs_re ]]; then
        echo "elektrine-node-bootstrap: ERROR invalid KT_WITNESS_LOGS format" >&2
        return 1
      fi
      KT_WITNESS_LOGS="$val"
      continue
    fi

    if [[ "$val" == *'$'* || "$val" == *'`'* || "$val" == *';'* || "$val" == *'|'* || "$val" == *'&'* || "$val" == *'<'* || "$val" == *'>'* || "$val" == *'\'* ]]; then
      echo "elektrine-node-bootstrap: ERROR disallowed shell metacharacter in ${key}" >&2
      return 1
    fi

    case "$key" in
      NODE_PUBLIC_ID) NODE_PUBLIC_ID="$val" ;;
      NODE_HOSTNAME) NODE_HOSTNAME="$val" ;;
      NODE_ROLES) NODE_ROLES="$val" ;;
      NODE_RSPAMD_ENABLED) NODE_RSPAMD_ENABLED="$val" ;;
      NODE_API_KEY) NODE_API_KEY="$val" ;;
      NODE_WEBHOOK_SECRET) NODE_WEBHOOK_SECRET="$val" ;;
      ELEKTRINE_API_BASE_URL) ELEKTRINE_API_BASE_URL="$val" ;;
      NODE_CONTROL_PLANE_URL) NODE_CONTROL_PLANE_URL="$val" ;;
      NODE_CONTROL_PLANE_HOST) NODE_CONTROL_PLANE_HOST="$val" ;;
      NODE_ROLE_MASK_DIGEST) NODE_ROLE_MASK_DIGEST="$val" ;;
      NODE_CUSTOM_DOMAIN) NODE_CUSTOM_DOMAIN="$val" ;;
      NODE_PUBLIC_IFACE) NODE_PUBLIC_IFACE="$val" ;;
      NODE_HEARTBEAT_INTERVAL_SECS) NODE_HEARTBEAT_INTERVAL_SECS="$val" ;;
      NODE_MLOCKALL_ACTIVE) NODE_MLOCKALL_ACTIVE="$val" ;;
      EDGE_SITE_HMAC_SECRET) EDGE_SITE_HMAC_SECRET="$val" ;;
      EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX) EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX="$val" ;;
      EDGE_OHTTP_GATEWAY_URL) EDGE_OHTTP_GATEWAY_URL="$val" ;;
      MAID_FLEET_REGISTRATION_KEY) MAID_FLEET_REGISTRATION_KEY="$val" ;;
      KT_WITNESS_LOG_ORIGIN) KT_WITNESS_LOG_ORIGIN="$val" ;;
      KT_WITNESS_LOG_PUBKEY) KT_WITNESS_LOG_PUBKEY="$val" ;;
      *)
        echo "elektrine-node-bootstrap: ERROR unknown key in ${env_file}: ${key}" >&2
        return 1
        ;;
    esac
  done < "$env_file"

  if [[ -n "$NODE_CONTROL_PLANE_URL" ]] && ! is_allowed_api_url "$NODE_CONTROL_PLANE_URL"; then
    echo "elektrine-node-bootstrap: ERROR untrusted NODE_CONTROL_PLANE_URL: ${NODE_CONTROL_PLANE_URL}" >&2
    return 1
  fi

  if [[ -n "$EDGE_OHTTP_GATEWAY_URL" ]] && ! is_allowed_api_url "$EDGE_OHTTP_GATEWAY_URL"; then
    echo "elektrine-node-bootstrap: ERROR untrusted EDGE_OHTTP_GATEWAY_URL: ${EDGE_OHTTP_GATEWAY_URL}" >&2
    return 1
  fi

  if [[ -z "$NODE_PUBLIC_ID" || ! "$NODE_PUBLIC_ID" =~ ^[A-Za-z0-9_-]{3,64}$ ]]; then
    echo "elektrine-node-bootstrap: ERROR invalid or missing NODE_PUBLIC_ID" >&2
    return 1
  fi

  NODE_HOSTNAME="$(_normalize_hostname "$NODE_HOSTNAME")"
  if [[ -z "$NODE_HOSTNAME" || ! "$NODE_HOSTNAME" =~ ^[a-z0-9.-]{3,253}$ ]]; then
    echo "elektrine-node-bootstrap: ERROR invalid or missing NODE_HOSTNAME" >&2
    return 1
  fi

  if [[ -z "$NODE_API_KEY" ]]; then
    echo "elektrine-node-bootstrap: ERROR missing NODE_API_KEY" >&2
    return 1
  fi

  if ! is_allowed_api_url "$ELEKTRINE_API_BASE_URL"; then
    echo "elektrine-node-bootstrap: ERROR untrusted ELEKTRINE_API_BASE_URL: ${ELEKTRINE_API_BASE_URL}" >&2
    return 1
  fi

  NODE_ROLES="$(validate_roles "$NODE_ROLES")" || return 1

  local effective_rspamd="false"
  if [[ "$(normalize_bool "$NODE_RSPAMD_ENABLED")" == "true" ]]; then
    if role_enabled "$NODE_ROLES" "mta_relay"; then
      effective_rspamd="true"
    else
      echo "elektrine-node-bootstrap: notice ignoring NODE_RSPAMD_ENABLED=true without mta_relay role" >&2
      effective_rspamd="false"
    fi
  fi
  NODE_RSPAMD_ENABLED="$effective_rspamd"

  NODE_COMPUTED_ROLE_MASK_DIGEST="$(compute_role_mask_digest "$NODE_ROLES" "$NODE_RSPAMD_ENABLED")" || return 1

  if [[ -n "$NODE_ROLE_MASK_DIGEST" ]]; then
    local expected_lower
    expected_lower="$(_trim_lower "$NODE_ROLE_MASK_DIGEST")"
    if [[ "$expected_lower" != "$NODE_COMPUTED_ROLE_MASK_DIGEST" ]]; then
      echo "elektrine-node-bootstrap: ERROR role_mask_digest mismatch (expected=${expected_lower}, computed=${NODE_COMPUTED_ROLE_MASK_DIGEST})" >&2
      return 1
    fi
  fi

  return 0
}

# -- Boot-Time Activation & Reporting ----------------------------------------

_write_atomic() {
  local dest="$1"
  local mode="$2"
  local content="$3"
  mkdir -p "$(dirname "$dest")"
  local tmp
  tmp="$(mktemp "$(dirname "$dest")/.tmp.XXXXXX")"
  chmod "$mode" "$tmp"
  printf '%s\n' "$content" > "$tmp"
  mv -f "$tmp" "$dest"
}

configure_role_runtime_env() {
  mkdir -p "$NODE_ROLE_ENV_DIR"
  chmod 0750 "$NODE_ROLE_ENV_DIR"
  chown 0:10001 "$NODE_ROLE_ENV_DIR" 2>/dev/null || true

  if role_enabled "$NODE_ROLES" "mta_relay"; then
    local mta_env="${NODE_ROLE_ENV_DIR}/mta.env"
    local mta_body
    mta_body="PHOENIX_BASE_URL=${ELEKTRINE_API_BASE_URL%/}
MTA_WEBHOOK_URL=${ELEKTRINE_API_BASE_URL%/}/api/mta/inbound
PHOENIX_API_KEY=${NODE_WEBHOOK_SECRET:-$NODE_API_KEY}
MTA_INBOUND_API_KEY=${NODE_API_KEY}
MTA_OUTBOUND_API_KEY=${NODE_API_KEY}
ELEKTRINE_MX_HOSTNAME=${NODE_HOSTNAME}
ELEKTRINE_MX_ROLE=dedicated
ELEKTRINE_PRIMARY_DOMAIN=${NODE_CUSTOM_DOMAIN:-$NODE_HOSTNAME}"
    _write_atomic "$mta_env" 0600 "$mta_body"
  fi

  if role_enabled "$NODE_ROLES" "edge_proxy" || role_enabled "$NODE_ROLES" "ohttp_relay"; then
    local edge_env="${NODE_ROLE_ENV_DIR}/edge.env"
    local edge_ohttp_gw="${EDGE_OHTTP_GATEWAY_URL:-https://${NODE_CONTROL_PLANE_HOST:-elektrine.com}/api/ohttp}"
    local edge_body
    edge_body="EDGE_SITE_NAME=${NODE_HOSTNAME}
EDGE_CONTROL_PLANE_URL=${ELEKTRINE_API_BASE_URL%/}
EDGE_SITE_TOKEN=${NODE_API_KEY}
EDGE_OHTTP_GATEWAY_URL=${edge_ohttp_gw}
EDGE_PRODUCTION=1"
    if [[ -n "${EDGE_SITE_HMAC_SECRET:-}" ]]; then
      edge_body="${edge_body}
EDGE_SITE_HMAC_SECRET=${EDGE_SITE_HMAC_SECRET}"
    fi
    if [[ -n "${EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX:-}" ]]; then
      edge_body="${edge_body}
EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=${EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX}"
    fi
    _write_atomic "$edge_env" 0640 "$edge_body"
    chown 0:10001 "$edge_env" 2>/dev/null || true
  fi

  if role_enabled "$NODE_ROLES" "maid_exit"; then
    local maid_env="${NODE_ROLE_ENV_DIR}/maid.env"
    local maid_body
    maid_body="CONTROL_PLANE_URL=${ELEKTRINE_API_BASE_URL%/}
NODE_NAME=${NODE_HOSTNAME}
ENDPOINT_HOST=${NODE_HOSTNAME}
LISTEN_PORT=51820
API_KEY=${NODE_API_KEY}"
    if [[ -n "${MAID_FLEET_REGISTRATION_KEY:-}" ]]; then
      maid_body="${maid_body}
MAID_FLEET_REGISTRATION_KEY=${MAID_FLEET_REGISTRATION_KEY}"
    fi
    _write_atomic "$maid_env" 0600 "$maid_body"
  fi

  if role_enabled "$NODE_ROLES" "kt_witness"; then
    local kt_env="${NODE_ROLE_ENV_DIR}/kt-witness.env"
    local kt_body
    kt_body="KT_WITNESS_NAME=${NODE_HOSTNAME}
KT_WITNESS_LISTEN=0.0.0.0:8443"
    if [[ -n "${KT_WITNESS_LOG_ORIGIN:-}" ]]; then
      kt_body="${kt_body}
KT_WITNESS_LOG_ORIGIN=${KT_WITNESS_LOG_ORIGIN}"
    fi
    if [[ -n "${KT_WITNESS_LOG_PUBKEY:-}" ]]; then
      kt_body="${kt_body}
KT_WITNESS_LOG_PUBKEY=${KT_WITNESS_LOG_PUBKEY}"
    fi
    if [[ -n "${KT_WITNESS_LOGS:-}" ]]; then
      kt_body="${kt_body}
KT_WITNESS_LOGS=${KT_WITNESS_LOGS}"
    fi
    _write_atomic "$kt_env" 0640 "$kt_body"
    chown 0:10001 "$kt_env" 2>/dev/null || true
  fi
}

apply_node_firewall() {
  local rules
  rules="$(render_nftables_rules "$NODE_ROLES" "$NODE_PUBLIC_IFACE")" || return 1
  _write_atomic "$NODE_NFTABLES_CONF" 0644 "$rules"
  nft -c -f "$NODE_NFTABLES_CONF"
  nft -f "$NODE_NFTABLES_CONF"
}

start_enabled_role_units() {
  local unit
  while IFS= read -r unit; do
    [[ -z "$unit" ]] && continue
    echo "elektrine-node-bootstrap: starting role unit ${unit}"
    systemctl start --no-block "$unit"
  done < <(resolve_role_units "$NODE_ROLES" "$NODE_RSPAMD_ENABLED")
}

post_node_attestation() {
  local endpoint="${ELEKTRINE_API_BASE_URL%/}/api/compute/${NODE_PUBLIC_ID}/attest"
  local payload
  payload="$(NODE_ATT_WRITE_REPORT_DATA="$NODE_REPORT_DATA_FILE" build_attestation_metadata "$NODE_HOSTNAME" "$NODE_ROLES" "$NODE_RSPAMD_ENABLED")" || return 1

  local attempt delay=2
  for attempt in 1 2 3 4 5; do
    if curl -fsS --max-time 20 \
      -X POST "$endpoint" \
      -H "Authorization: Bearer ${NODE_API_KEY}" \
      -H "Content-Type: application/json" \
      --data-binary "$payload" >/dev/null; then
      echo "elektrine-node-bootstrap: attestation accepted by ${endpoint}"
      return 0
    fi
    echo "elektrine-node-bootstrap: attestation attempt ${attempt}/5 failed; retrying in ${delay}s" >&2
    sleep "$delay"
    delay=$(( delay * 2 ))
  done

  echo "elektrine-node-bootstrap: ERROR attestation failed after 5 attempts" >&2
  return 1
}

post_node_heartbeat() {
  local endpoint="${ELEKTRINE_API_BASE_URL%/}/api/compute/${NODE_PUBLIC_ID}/heartbeat"
  local payload
  payload="$(build_heartbeat_payload "$NODE_ROLES" "$NODE_COMPUTED_ROLE_MASK_DIGEST")" || return 1

  curl -fsS --max-time 15 \
    -X POST "$endpoint" \
    -H "Authorization: Bearer ${NODE_API_KEY}" \
    -H "Content-Type: application/json" \
    --data-binary "$payload" >/dev/null
}

main() {
  local cmd="${1:-bootstrap}"

  case "$cmd" in
    bootstrap)
      umask 077
      mkdir -p "$NODE_RUN_DIR"
      if [[ "$NODE_RUN_DIR" == "/run/elektrine" ]] && command -v getent >/dev/null 2>&1 && getent group elektrine >/dev/null 2>&1; then
        chown 10001:10001 "$NODE_RUN_DIR" 2>/dev/null || true
        chmod 0770 "$NODE_RUN_DIR"
      else
        chmod 0755 "$NODE_RUN_DIR"
      fi

      local env_file="${NODE_ENV_PATH:-$NODE_ENV_FILE}"
      if [[ ! -e "$env_file" && ! -L "$env_file" ]]; then
        bootstrap_node_env_from_cmdline "$env_file"
      fi

      load_node_env "$env_file"

      _write_atomic "$NODE_ROLE_MASK_FILE" 0644 "$NODE_COMPUTED_ROLE_MASK_DIGEST"
      echo "elektrine-node-bootstrap: verified roles=${NODE_ROLES} rspamd=${NODE_RSPAMD_ENABLED} role_mask_digest=${NODE_COMPUTED_ROLE_MASK_DIGEST}"

      apply_node_firewall
      configure_role_runtime_env
      start_enabled_role_units
      post_node_attestation

      if command -v systemctl >/dev/null 2>&1; then
        systemctl start --no-block elektrine-node-heartbeat.timer 2>/dev/null || true
      fi
      ;;
    attest)
      load_node_env "${NODE_ENV_PATH:-$NODE_ENV_FILE}"
      _write_atomic "$NODE_ROLE_MASK_FILE" 0644 "$NODE_COMPUTED_ROLE_MASK_DIGEST"
      post_node_attestation
      ;;
    heartbeat)
      load_node_env "${NODE_ENV_PATH:-$NODE_ENV_FILE}"
      post_node_heartbeat
      ;;
    *)
      echo "Usage: $0 [bootstrap|attest|heartbeat]" >&2
      return 2
      ;;
  esac
}

if [[ "${NODE_BOOTSTRAP_LIB_ONLY:-0}" != "1" && "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
