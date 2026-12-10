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

_cert_sha256_hex() {
  local cert_path="$1"
  [[ -s "$cert_path" ]] || return 1
  command -v openssl >/dev/null 2>&1 || return 1
  openssl x509 -in "$cert_path" -outform DER 2>/dev/null | _sha256_hex_stdin
}

_cert_spki_sha256_hex() {
  local cert_path="$1"
  [[ -s "$cert_path" ]] || return 1
  command -v openssl >/dev/null 2>&1 || return 1
  openssl x509 -in "$cert_path" -pubkey -noout 2>/dev/null \
    | openssl pkey -pubin -outform DER 2>/dev/null \
    | _sha256_hex_stdin
}

detect_public_iface() {
  local detected=""
  if command -v ip >/dev/null 2>&1; then
    detected="$(ip -o route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev" && i+1<=NF){print $(i+1); exit}}' || true)"
    if [[ -z "$detected" ]]; then
      detected="$(ip -6 -o route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev" && i+1<=NF){print $(i+1); exit}}' || true)"
    fi
    if [[ -z "$detected" ]]; then
      detected="$(ip -o link show up 2>/dev/null | awk -F': ' '{print $2}' | awk -F'@' '{print $1}' | grep -Ev '^(lo|wg|tun|tap|docker|br-|veth)' | head -n 1 || true)"
    fi
  fi
  if [[ -n "$detected" && "$detected" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]]; then
    printf '%s\n' "$detected"
  else
    printf 'eth0\n'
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
      maid_exit|maid_entry|mta_relay|edge_proxy|kt_witness|ohttp_relay|monarch_oracle|dns_secondary)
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

  local has_maid=0 has_maid_entry=0 has_mta=0 has_edge=0 has_kt=0 has_ohttp=0 has_monarch=0 has_dns=0
  role_enabled "$roles" "maid_exit" && has_maid=1
  role_enabled "$roles" "maid_entry" && has_maid_entry=1
  role_enabled "$roles" "mta_relay" && has_mta=1
  role_enabled "$roles" "edge_proxy" && has_edge=1
  role_enabled "$roles" "kt_witness" && has_kt=1
  role_enabled "$roles" "ohttp_relay" && has_ohttp=1
  role_enabled "$roles" "monarch_oracle" && has_monarch=1
  role_enabled "$roles" "dns_secondary" && has_dns=1

  local -a tcp_ports=()
  local -a udp_ports=()

  if [[ "$has_mta" -eq 1 ]]; then
    tcp_ports+=(25 8443)
  fi

  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
    tcp_ports+=(80 443)
    udp_ports+=(443)
  fi

  if [[ "$has_maid" -eq 1 || "$has_maid_entry" -eq 1 ]]; then
    udp_ports+=(51820)
  fi

  if [[ "$has_dns" -eq 1 ]]; then
    tcp_ports+=(53)
    udp_ports+=(53)
  fi

  if [[ "$has_kt" -eq 1 || "$has_monarch" -eq 1 ]]; then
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

  if [[ "$has_mta" -eq 1 || "$has_monarch" -eq 1 ]]; then
    cat <<'EOF'
    # mta_relay / monarch_oracle loopback admin sockets (127.0.0.1 only)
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

  if [[ "$has_maid" -eq 1 || "$has_maid_entry" -eq 1 ]]; then
    cat <<'EOF'
    # maid tunnel clients: allow local filtering DNS relay (:53) and PQ PSK (:51821)
    # on wg* (maid-node's iptables INPUT rules still strictly isolate wg0 to gw_ip only).
    iifname "wg*" udp dport 53 accept
    iifname "wg*" tcp dport { 53, 51821 } accept
EOF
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
  if [[ "$has_maid_entry" -eq 1 ]]; then
    cat <<'EOF'
    # maid_entry zero-egress invariant: forward client WireGuard traffic ONLY into
    # encrypted exit trunks (wgt*), never directly out the public interface.
    iifname "wg*" oifname "wgt*" accept
EOF
  fi

  cat <<'EOF'
    counter drop
  }

  chain output {
    type filter hook output priority 0; policy accept;
    oifname "lo" accept
    ct state invalid counter drop
    # Allow encrypted DNS-over-TLS (TCP 853) for systemd-resolved.
    tcp dport 853 accept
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
  local has_edge=0 has_ohttp=0 has_mta=0 has_kt=0 has_monarch=0 has_dns=0 has_maid=0 has_maid_entry=0 need_control_tls=0 need_edge_caddy=0
  role_enabled "$roles" "edge_proxy" && has_edge=1
  role_enabled "$roles" "ohttp_relay" && has_ohttp=1
  role_enabled "$roles" "mta_relay" && has_mta=1
  role_enabled "$roles" "kt_witness" && has_kt=1
  role_enabled "$roles" "monarch_oracle" && has_monarch=1
  role_enabled "$roles" "dns_secondary" && has_dns=1
  role_enabled "$roles" "maid_exit" && has_maid=1
  role_enabled "$roles" "maid_entry" && has_maid_entry=1
  if [[ "$has_mta" -eq 1 || "$has_kt" -eq 1 || "$has_monarch" -eq 1 ]]; then
    need_control_tls=1
  fi
  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
    need_edge_caddy=1
  fi

  if [[ "$has_mta" -eq 1 ]]; then
    if [[ "$rspamd_bool" == "true" ]]; then
      units+=(elektrine-rspamd.service)
    fi
    units+=(elektrine-mta-outbound.service elektrine-mta-inbound.service)
  fi

  if [[ "$need_control_tls" -eq 1 ]]; then
    units+=(elektrine-node-control-tls.service)
  fi

  if [[ "$need_edge_caddy" -eq 1 ]]; then
    units+=(caddy.service)
  fi

  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
    units+=(elektrine-edge.service elektrine-edge-seal-caddy-cache.timer)
    if [[ "$has_edge" -eq 1 ]]; then
      units+=(elektrine-edge-export-ech.timer elektrine-edge-caddy-reload.path elektrine-edge-ingress.service)
    fi
  fi

  if [[ "$has_maid" -eq 1 || "$has_maid_entry" -eq 1 ]]; then
    units+=(elektrine-maid-agent.service)
  fi

  if [[ "$has_dns" -eq 1 ]]; then
    units+=(elektrine-dns-mirror.service)
  fi

  if [[ "$has_kt" -eq 1 ]]; then
    units+=(elektrine-kt-witness.service elektrine-seal-kt-witness-state.timer)
  fi

  if [[ "$has_monarch" -eq 1 ]]; then
    units+=(elektrine-monarch.service)
  fi

  local u
  for u in ${units[@]+"${units[@]}"}; do
    printf '%s\n' "$u"
  done
}

# -- Real Process & Binary Inspection Helpers --------------------------------

# Resolves the primary active role binary to hash for binary_sha256,
# falling back to uki-seal (and finally this script in local unit tests)
# only if no active role binary exists on disk.
resolve_primary_role_binary() {
  local norm_roles="${1:-}"
  local bin_dir="${NODE_BIN_DIR:-/usr/local/bin}"
  local candidate=""

  if role_enabled "$norm_roles" "edge_proxy" || role_enabled "$norm_roles" "ohttp_relay"; then
    candidate="${bin_dir}/elektrine-edge"
    [[ -f "$candidate" ]] && { printf '%s\n' "$candidate"; return 0; }
  fi
  if role_enabled "$norm_roles" "maid_exit" || role_enabled "$norm_roles" "maid_entry"; then
    candidate="${bin_dir}/maid-node"
    [[ -f "$candidate" ]] && { printf '%s\n' "$candidate"; return 0; }
  fi
  if role_enabled "$norm_roles" "dns_secondary"; then
    candidate="${bin_dir}/elektrine-dns-mirror"
    [[ -f "$candidate" ]] && { printf '%s\n' "$candidate"; return 0; }
  fi
  if role_enabled "$norm_roles" "mta_relay"; then
    for candidate in "${bin_dir}/mta-inbound" "${bin_dir}/mta-outbound"; do
      [[ -f "$candidate" ]] && { printf '%s\n' "$candidate"; return 0; }
    done
  fi
  if role_enabled "$norm_roles" "kt_witness"; then
    candidate="${bin_dir}/kt-witness"
    [[ -f "$candidate" ]] && { printf '%s\n' "$candidate"; return 0; }
  fi
  if role_enabled "$norm_roles" "monarch_oracle"; then
    candidate="${bin_dir}/monarch"
    [[ -f "$candidate" ]] && { printf '%s\n' "$candidate"; return 0; }
  fi
  if [[ -f "${bin_dir}/uki-seal" ]]; then
    printf '%s\n' "${bin_dir}/uki-seal"
    return 0
  fi
  printf '%s\n' "${BASH_SOURCE[0]}"
}

# Inspects /proc/[0-9]*/status for running Elektrine managed daemons
# (mta-inbound, mta-outbound, elektrine-edge, maid-node, kt-witness).
# Prints "true" ONLY if at least one managed daemon is found AND every found
# managed daemon has VmLck > 0 kB. Fails closed ("false") otherwise.
detect_managed_daemons_mlockall() {
  local proc_root="${NODE_PROC_ROOT:-/proc}"
  python3 - "$proc_root" <<'PY'
import os
import re
import sys

proc_root = sys.argv[1]
managed = {"mta-inbound", "mta-outbound", "elektrine-edge", "maid-node", "kt-witness", "monarch", "elektrine-dns-mirror", "elektrine-dns-m"}
found = 0
all_locked = True

if os.path.isdir(proc_root):
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        status_path = os.path.join(proc_root, entry, "status")
        try:
            with open(status_path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
        except OSError:
            continue
        name = ""
        vmlck_kb = 0
        for line in content.splitlines():
            if line.startswith("Name:"):
                name = line.split(":", 1)[1].strip()
            elif line.startswith("VmLck:"):
                m = re.search(r"(\d+)", line.split(":", 1)[1])
                if m:
                    vmlck_kb = int(m.group(1))
        if name in managed:
            found += 1
            if vmlck_kb <= 0:
                all_locked = False

print("true" if (found > 0 and all_locked) else "false")
PY
}

# Inspects /proc/[0-9]*/limits for running managed daemons (or /proc/self/limits
# / unmodified ulimit -c if no managed daemons are present) without mutating ulimit.
detect_rlimit_core_zero() {
  local proc_root="${NODE_PROC_ROOT:-/proc}"
  local checked
  checked="$(
    python3 - "$proc_root" <<'PY'
import os
import sys

proc_root = sys.argv[1]
managed = {"mta-inbound", "mta-outbound", "elektrine-edge", "maid-node", "kt-witness", "monarch", "elektrine-dns-mirror", "elektrine-dns-m"}


def limits_core_is_zero(limits_path: str):
    try:
        with open(limits_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("Max core file size"):
                    parts = line[len("Max core file size") :].split()
                    if len(parts) >= 2:
                        return parts[0] == "0" and parts[1] == "0"
    except OSError:
        return None
    return None


found = 0
all_zero = True
if os.path.isdir(proc_root):
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        status_path = os.path.join(proc_root, entry, "status")
        try:
            with open(status_path, "r", encoding="utf-8", errors="replace") as fh:
                name = ""
                for line in fh:
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                        break
        except OSError:
            continue
        if name in managed:
            found += 1
            res = limits_core_is_zero(os.path.join(proc_root, entry, "limits"))
            if res is not True:
                all_zero = False

if found > 0:
    print("true" if all_zero else "false")
else:
    self_res = limits_core_is_zero(os.path.join(proc_root, "self", "limits"))
    if self_res is True:
        print("true")
    elif self_res is False:
        print("false")
    else:
        print("unknown")
PY
  )"
  if [[ "$checked" == "true" || "$checked" == "false" ]]; then
    printf '%s\n' "$checked"
    return 0
  fi
  if [[ "$(ulimit -c 2>/dev/null || echo "")" == "0" ]]; then
    printf 'true\n'
  else
    printf 'false\n'
  fi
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
    local self_target
    self_target="$(resolve_primary_role_binary "$norm_roles")"
    binary_sha256="$(_sha256_hex_stdin < "$self_target")"
  fi

  local proc_root="${NODE_PROC_ROOT:-/proc}"
  local proc_meminfo_file="${NODE_PROC_MEMINFO_FILE:-${proc_root}/meminfo}"
  local swap_bytes="${NODE_SWAP_BYTES:-}"
  if [[ -z "$swap_bytes" ]]; then
    if [[ -r "$proc_meminfo_file" ]]; then
      local swap_kb
      swap_kb="$(awk '/^SwapTotal:/ {print $2; exit}' "$proc_meminfo_file" 2>/dev/null || echo 0)"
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
  local monarch_r255_pubkey="${NODE_MONARCH_R255_PUBKEY_HEX:-}"
  local sev_report="${NODE_SEV_SNP_REPORT_B64:-}"
  local tls_cert_sha256="${NODE_TLS_CERT_SHA256:-}"
  local tls_spki_sha256="${NODE_TLS_SPKI_SHA256:-}"
  if [[ -z "$tls_cert_sha256" || -z "$tls_spki_sha256" ]]; then
    local default_tls_cert="${NODE_TLS_DIR:-${NODE_RUN_DIR}/tls}/fullchain.pem"
    if [[ -s "$default_tls_cert" && ! -L "$default_tls_cert" ]]; then
      [[ -z "$tls_cert_sha256" ]] && tls_cert_sha256="$(_cert_sha256_hex "$default_tls_cert" || true)"
      [[ -z "$tls_spki_sha256" ]] && tls_spki_sha256="$(_cert_spki_sha256_hex "$default_tls_cert" || true)"
    fi
  fi

  local lockdown_mode="${NODE_KERNEL_LOCKDOWN:-}"
  local lockdown_file="${NODE_LOCKDOWN_FILE:-/sys/kernel/security/lockdown}"
  if [[ -z "$lockdown_mode" && -r "$lockdown_file" ]]; then
    lockdown_mode="$(sed -n 's/.*\[\([a-z]*\)\].*/\1/p' "$lockdown_file" 2>/dev/null | head -n 1 || true)"
  fi

  local proc_mounts_file="${NODE_PROC_MOUNTS_FILE:-${proc_root}/mounts}"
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
    rlimit_core_zero="$(detect_rlimit_core_zero)"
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

  # Actually inspect /proc/[0-9]*/status VmLck on running managed daemons.
  # Never fabricate mlockall_active="true" or trust an env override.
  local mlockall_active
  mlockall_active="$(detect_managed_daemons_mlockall)"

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
    NODE_ATT_MONARCH_R255_PUBKEY_HEX="$monarch_r255_pubkey" \
    NODE_ATT_TLS_CERT_SHA256="$tls_cert_sha256" \
    NODE_ATT_TLS_SPKI_SHA256="$tls_spki_sha256" \
    NODE_ATT_KERNEL_LOCKDOWN="$lockdown_mode" \
    NODE_ATT_ECH_CFG="$ech_cfg" \
    NODE_ATT_OHTTP_CFG="$ohttp_cfg" \
    NODE_ATT_PROC_MOUNTS_FILE="$proc_mounts_file" \
    NODE_ATT_PROC_MEMINFO_FILE="$proc_meminfo_file" \
    NODE_ATT_PROC_NET_DIR="${NODE_PROC_NET_DIR:-${proc_root}/net}" \
    NODE_ATT_SHELL_ROOT="${NODE_SHELL_ROOT:-}" \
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

monarch_r255_pub = os.environ.get("NODE_ATT_MONARCH_R255_PUBKEY_HEX", "").strip().lower()
if monarch_r255_pub and re.fullmatch(r"[0-9a-f]{64}", monarch_r255_pub):
    measurements["monarch_r255_pubkey_hex"] = monarch_r255_pub

tls_cert_sha256 = os.environ.get("NODE_ATT_TLS_CERT_SHA256", "").strip().lower()
if tls_cert_sha256 and re.fullmatch(r"[0-9a-f]{64}", tls_cert_sha256):
    measurements["tls_cert_sha256"] = tls_cert_sha256

tls_spki_sha256 = os.environ.get("NODE_ATT_TLS_SPKI_SHA256", "").strip().lower()
if tls_spki_sha256 and re.fullmatch(r"[0-9a-f]{64}", tls_spki_sha256):
    measurements["tls_spki_sha256"] = tls_spki_sha256

kernel_lockdown = os.environ.get("NODE_ATT_KERNEL_LOCKDOWN", "").strip().lower()
if kernel_lockdown in ("none", "integrity", "confidentiality"):
    measurements["kernel_lockdown"] = kernel_lockdown

ech_cfg = os.environ.get("NODE_ATT_ECH_CFG", "").strip()
if ech_cfg:
    measurements["ech_config_list_b64"] = ech_cfg
    measurements["ech_sha256"] = hashlib.sha256(ech_cfg.encode("utf-8")).hexdigest()

ohttp_cfg = os.environ.get("NODE_ATT_OHTTP_CFG", "").strip()
if ohttp_cfg:
    measurements["ohttp_key_config_b64"] = ohttp_cfg
    measurements["ohttp_sha256"] = hashlib.sha256(ohttp_cfg.encode("utf-8")).hexdigest()


def collect_runtime_invariants():
    mounts_path = os.environ.get("NODE_ATT_PROC_MOUNTS_FILE", "/proc/mounts")
    meminfo_path = os.environ.get("NODE_ATT_PROC_MEMINFO_FILE", "/proc/meminfo")
    proc_net_dir = os.environ.get("NODE_ATT_PROC_NET_DIR", "/proc/net")
    shell_root = os.environ.get("NODE_ATT_SHELL_ROOT", "")
    if not os.path.isfile(mounts_path):
        return None

    try:
        with open(mounts_path, "r", encoding="utf-8", errors="replace") as fh:
            proc_mounts = fh.read()
    except OSError:
        return None

    allowed_fs = {
        "tmpfs", "ramfs", "rootfs", "proc", "sysfs", "devtmpfs", "devpts",
        "securityfs", "efivarfs", "squashfs", "erofs", "pstore", "bpf",
        "tracefs", "debugfs", "configfs", "fusectl", "mqueue", "hugetlbfs",
        "autofs", "nsfs", "binfmt_misc", "selinuxfs",
    }
    persistent_prefixes = (
        "/dev/sd", "/dev/vd", "/dev/nvme", "/dev/mmcblk", "/dev/xvd",
        "/dev/mapper/", "/dev/dm-", "/dev/md",
    )

    entries = []
    for line in proc_mounts.splitlines():
        cols = line.split()
        if len(cols) >= 4:
            entries.append((cols[0], cols[1], cols[2], cols[3]))

    def path_backed_by_volatile(path_str: str) -> bool:
        best_len = 0
        best_fs = None
        for _dev, mp, fs, _opts in entries:
            if fs == "overlay":
                continue
            matches = (
                mp == "/"
                or path_str == mp
                or (path_str.startswith(mp) and len(path_str) > len(mp) and path_str[len(mp)] == "/")
            )
            if matches and len(mp) >= best_len:
                best_len = len(mp)
                best_fs = fs
        return best_fs in ("tmpfs", "ramfs")

    writable = []
    for dev, mp, fs, opts in entries:
        opt_list = opts.split(",")
        if "ro" in opt_list:
            continue
        if any(dev.startswith(p) for p in persistent_prefixes):
            writable.append(mp)
        elif fs == "overlay":
            upper = next((o[len("upperdir=") :] for o in opt_list if o.startswith("upperdir=") and len(o) > len("upperdir=")), "")
            ok = False
            if upper:
                if path_backed_by_volatile(upper):
                    ok = True
                elif upper.startswith("/newroot/"):
                    ok = path_backed_by_volatile(upper[len("/newroot") :])
            if not ok:
                writable.append(mp)
        elif not (fs.startswith("cgroup") or fs in allowed_fs):
            writable.append(mp)
    writable = sorted(set(writable))
    zero_writable = len(writable) == 0

    swap_total_kb = max(0, int(os.environ.get("NODE_ATT_SWAP_BYTES", "0"))) // 1024
    if os.path.isfile(meminfo_path):
        try:
            with open(meminfo_path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.lstrip().startswith("SwapTotal:"):
                        parts = line.split(":", 1)[1].split()
                        swap_total_kb = int(parts[0]) if parts else (2**64 - 1)
                        break
        except Exception:
            swap_total_kb = 2**64 - 1
    zero_swap = swap_total_kb == 0

    forbidden_shells = [
        "/usr/sbin/sshd", "/sbin/sshd", "/usr/bin/ssh",
        "/usr/sbin/dropbear", "/usr/bin/dropbear",
        "/usr/sbin/telnetd", "/usr/sbin/in.telnetd",
        "/usr/sbin/rshd", "/usr/sbin/in.rshd",
        "/usr/bin/sudo", "/bin/su", "/usr/bin/su",
        "/bin/login", "/usr/bin/login", "/sbin/agetty", "/usr/sbin/agetty",
    ]
    found_shells = []
    for sp in forbidden_shells:
        check_path = (shell_root.rstrip("/") + sp) if shell_root else sp
        if os.path.exists(check_path):
            found_shells.append(sp)
    found_shells = sorted(set(found_shells))
    zero_shells = len(found_shells) == 0

    forbidden_ports = {514, 2003, 2004, 4317, 4318, 5044, 6514, 8125, 9090, 9200, 9300, 24224}
    net_tables = []
    for name in ("tcp", "tcp6", "udp", "udp6"):
        p = os.path.join(proc_net_dir, name)
        if os.path.isfile(p):
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    net_tables.append(fh.read())
            except OSError:
                pass
    if not net_tables:
        found_ports = [514]
    else:
        ports_set = set()
        for tbl in net_tables:
            for line in tbl.splitlines():
                cols = line.split()
                if len(cols) < 4 or not cols[0].endswith(":"):
                    continue
                if ":" not in cols[2]:
                    continue
                try:
                    rem_port = int(cols[2].rsplit(":", 1)[1], 16)
                    st = int(cols[3], 16)
                except ValueError:
                    continue
                if rem_port != 0 and st in (0x01, 0x02, 0x07) and rem_port in forbidden_ports:
                    ports_set.add(rem_port)
        found_ports = sorted(ports_set)
    zero_outbound = len(found_ports) == 0

    all_passed = zero_writable and zero_swap and zero_shells and zero_outbound
    inv_canonical = (
        "zero-log-invariants-v1\n"
        f"all_passed={'true' if all_passed else 'false'}\n"
        f"found_shell_paths={','.join(found_shells)}\n"
        f"swap_total_kb={swap_total_kb}\n"
        f"unauthorized_outbound_ports={','.join(str(p) for p in found_ports)}\n"
        f"writable_non_tmpfs_mounts={','.join(writable)}\n"
        f"zero_shell_or_ssh_binaries={'true' if zero_shells else 'false'}\n"
        f"zero_swap={'true' if zero_swap else 'false'}\n"
        f"zero_unauthorized_outbound_sockets={'true' if zero_outbound else 'false'}\n"
        f"zero_writable_block_mounts={'true' if zero_writable else 'false'}\n"
    )
    digest_hex = hashlib.sha256(inv_canonical.encode("utf-8")).hexdigest()
    return {
        "version": "zero-log-invariants-v1",
        "zero_writable_block_mounts": zero_writable,
        "writable_non_tmpfs_mounts": writable,
        "swap_total_kb": swap_total_kb,
        "zero_swap": zero_swap,
        "zero_shell_or_ssh_binaries": zero_shells,
        "found_shell_paths": found_shells,
        "zero_unauthorized_outbound_sockets": zero_outbound,
        "unauthorized_outbound_ports": found_ports,
        "all_passed": all_passed,
        "invariants_digest_hex": digest_hex,
    }


runtime_invariants = collect_runtime_invariants()
if runtime_invariants is not None:
    measurements["runtime_invariants_digest"] = runtime_invariants["invariants_digest_hex"]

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
if runtime_invariants is not None:
    payload["runtime_invariants"] = runtime_invariants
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
  NODE_HB_NET_DIR="${NODE_SYS_CLASS_NET:-/sys/class/net}" \
  python3 - <<'PY'
import json
import os
import re

def read_external_nic_bytes(net_dir):
    rx_total = 0
    tx_total = 0
    found = False
    skip_prefixes = ("lo", "wg", "tun", "tap", "veth", "docker", "br-", "virbr", "tailscale", "wt", "sit", "gre")
    if not os.path.isdir(net_dir):
        return None, None
    for iface in sorted(os.listdir(net_dir)):
        if iface == "lo" or iface.startswith(skip_prefixes):
            continue
        stats_dir = os.path.join(net_dir, iface, "statistics")
        rx_path = os.path.join(stats_dir, "rx_bytes")
        tx_path = os.path.join(stats_dir, "tx_bytes")
        try:
            with open(rx_path, "r", encoding="utf-8") as f:
                rx = int(f.read().strip())
            with open(tx_path, "r", encoding="utf-8") as f:
                tx = int(f.read().strip())
            if rx >= 0 and tx >= 0:
                rx_total += rx
                tx_total += tx
                found = True
        except Exception:
            continue
    return (rx_total, tx_total) if found else (None, None)

metrics = {
    "roles": os.environ["NODE_HB_ROLES"],
    "uptime_secs": int(os.environ.get("NODE_HB_UPTIME") or 0),
}
rx_bytes, tx_bytes = read_external_nic_bytes(os.environ.get("NODE_HB_NET_DIR", "/sys/class/net"))
if rx_bytes is not None and tx_bytes is not None:
    metrics["rx_bytes"] = rx_bytes
    metrics["tx_bytes"] = tx_bytes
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

# Computes the exact 64-byte AMD SEV-SNP REPORT_DATA (128 lowercase hex chars)
# for attestation-gated node bootstrap:
#   SHA-512("elektrine-node-bootstrap-v1:" || node_id || ":" || bootstrap_nonce || ":" || x25519_pub_b64)
compute_bootstrap_report_data_hex() {
  local node_id="${1:?missing node_id}"
  local bootstrap_nonce="${2:?missing bootstrap_nonce}"
  local x25519_pub_b64="${3:?missing x25519_pub_b64}"

  python3 - "$node_id" "$bootstrap_nonce" "$x25519_pub_b64" <<'PY'
import hashlib
import sys

node_id, nonce, pub_b64 = sys.argv[1:4]
binding = f"elektrine-node-bootstrap-v1:{node_id.strip()}:{nonce.strip()}:{pub_b64.strip()}".encode("utf-8")
print(hashlib.sha512(binding).hexdigest())
PY
}

# Fetches one-time node.env into RAM tmpfs using kernel cmdline parameters.
#
# Preferred mode (AMD SEV-SNP attestation-gated encrypted bootstrap):
#   `elektrine.node_id`, `elektrine.control_plane`, `elektrine.bootstrap_nonce`
#   Generates an ephemeral X25519 keypair in RAM, binds it with node_id and
#   bootstrap_nonce into 64-byte SEV-SNP REPORT_DATA, requests a hardware
#   SEV-SNP attestation report, POSTs it to the control plane, and AES-256-GCM
#   decrypts the returned `node-bootstrap-box-v1` envelope directly into 0600
#   RAM tmpfs `node.env` before scrubbing the ephemeral private key.
#
# Legacy fallback mode (ONLY when /dev/sev-guest and NODE_SEV_SNP_REPORT_CMD
# are unavailable OR elektrine.bootstrap_nonce is absent):
#   `elektrine.node_id`, `elektrine.control_plane`, `elektrine.bootstrap_token`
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
  local bootstrap_nonce=""
  local bootstrap_token=""
  local control_plane=""
  local token
  while IFS= read -r token; do
    [[ -z "$token" ]] && continue
    case "$token" in
      elektrine.node_id=*)
        node_id="${token#elektrine.node_id=}"
        ;;
      elektrine.bootstrap_nonce=*)
        bootstrap_nonce="${token#elektrine.bootstrap_nonce=}"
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

  control_plane="${control_plane%/}"
  local elektrine_https_re='^https://([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.)?elektrine\.com(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
  local loopback_re='^http://127\.0\.0\.1:[0-9]{1,5}(/[A-Za-z0-9._~/-]*)?$'
  if [[ -z "$control_plane" ]] || { [[ ! "$control_plane" =~ $elektrine_https_re ]] && [[ ! "$control_plane" =~ $loopback_re ]]; }; then
    echo "elektrine-node-bootstrap: ERROR missing or disallowed elektrine.control_plane: ${control_plane}" >&2
    return 1
  fi

  local token_re='^[A-Za-z0-9._~+/=-]{8,255}$'
  local sev_dev="${NODE_SEV_GUEST_DEV:-/dev/sev-guest}"
  local sev_report_cmd="${NODE_SEV_SNP_REPORT_CMD:-}"
  local sev_available=0
  if [[ -c "$sev_dev" || -n "$sev_report_cmd" ]]; then
    sev_available=1
  fi

  local boot_mode=""
  if [[ -n "$bootstrap_nonce" ]]; then
    if [[ ! "$bootstrap_nonce" =~ $token_re ]]; then
      echo "elektrine-node-bootstrap: ERROR invalid elektrine.bootstrap_nonce in ${cmdline_path}" >&2
      return 1
    fi
    if [[ "$sev_available" -eq 1 ]]; then
      boot_mode="attested"
    elif [[ -n "$bootstrap_token" && "$bootstrap_token" =~ $token_re ]]; then
      echo "elektrine-node-bootstrap: notice SEV-SNP device unavailable; falling back to legacy bootstrap_token" >&2
      boot_mode="legacy"
    else
      echo "elektrine-node-bootstrap: ERROR elektrine.bootstrap_nonce requires ${sev_dev} or NODE_SEV_SNP_REPORT_CMD" >&2
      return 1
    fi
  else
    if [[ -z "$bootstrap_token" || ! "$bootstrap_token" =~ $token_re ]]; then
      echo "elektrine-node-bootstrap: ERROR missing or invalid elektrine.bootstrap_token in ${cmdline_path}" >&2
      return 1
    fi
    boot_mode="legacy"
  fi

  local endpoint="${control_plane}/api/compute/nodes/${node_id}/bootstrap"
  local max_attempts="${NODE_BOOTSTRAP_MAX_ATTEMPTS:-5}"
  local attempt=1
  local delay=2
  local node_env=""
  local rc=0

  while [[ "$attempt" -le "$max_attempts" ]]; do
    rc=0
    if [[ "$boot_mode" == "attested" ]]; then
      node_env="$(
        NODE_BOOT_ENDPOINT="$endpoint" \
        NODE_BOOT_NODE_ID="$node_id" \
        NODE_BOOT_NONCE="$bootstrap_nonce" \
        NODE_BOOT_SEV_DEV="$sev_dev" \
        NODE_BOOT_SEV_CMD="$sev_report_cmd" \
        python3 - <<'PY'
import base64
import ctypes
import ctypes.util
import fcntl
import hashlib
import hmac
import json
import os
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

SNP_GET_REPORT = 0xC0205300
SEV_SNP_REPORT_BYTES = 1184
SEV_SNP_RESP_HEADER_BYTES = 32
X25519_SPKI_PREFIX = bytes.fromhex("302a300506032b656e032100")
EVP_CTRL_GCM_SET_IVLEN = 0x9
EVP_CTRL_GCM_SET_TAG = 0x11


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


def obtain_sev_snp_report(dev_path: str, report_cmd: str, report_data: bytes) -> str:
    if report_cmd:
        env = dict(os.environ)
        env["SEV_SNP_REPORT_DATA_HEX"] = report_data.hex()
        argv = shlex.split(report_cmd) + [report_data.hex()]
        raw = subprocess.check_output(argv, env=env, stderr=subprocess.PIPE).decode("utf-8").strip()
        if not raw:
            raise ValueError("empty SEV-SNP report from NODE_SEV_SNP_REPORT_CMD")
        base64.b64decode(raw, validate=True)
        return raw
    hw = fetch_sev_snp_report(dev_path, report_data)
    if not hw:
        raise RuntimeError(f"failed to obtain hardware SEV-SNP report from {dev_path}")
    return hw


def load_libcrypto():
    candidates = [
        "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
        "/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
        "/lib/x86_64-linux-gnu/libcrypto.so.3",
        "libcrypto.so.3",
        "libcrypto.so.1.1",
    ]
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        real_bin = os.path.realpath(openssl_bin)
        prefix_lib = os.path.join(os.path.dirname(os.path.dirname(real_bin)), "lib")
        for name in ("libcrypto.so.3", "libcrypto.dylib", "libcrypto.4.dylib", "libcrypto.3.dylib"):
            p = os.path.join(prefix_lib, name)
            if os.path.exists(p):
                candidates.insert(0, p)
    candidates.extend([
        "/opt/homebrew/lib/libcrypto.dylib",
        "/usr/local/lib/libcrypto.dylib",
    ])
    found = ctypes.util.find_library("crypto")
    if found and not (sys.platform == "darwin" and found == "/usr/lib/libcrypto.dylib"):
        candidates.append(found)

    for cand in candidates:
        try:
            lib = ctypes.CDLL(cand)
            if hasattr(lib, "EVP_aes_256_gcm") and hasattr(lib, "EVP_DecryptInit_ex"):
                return lib
        except OSError:
            continue
    raise RuntimeError("unable to load OpenSSL libcrypto for AES-256-GCM decryption")


def aes_256_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 12 or len(tag) != 16:
        raise ValueError("invalid AES-256-GCM parameter lengths")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM(key).decrypt(nonce, ciphertext + tag, aad)
    except ImportError:
        pass

    lib = load_libcrypto()
    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
    lib.EVP_DecryptInit_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.EVP_DecryptUpdate.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    lib.EVP_DecryptFinal_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_int),
    ]
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_void_p,
    ]

    key_buf = ctypes.create_string_buffer(key, 32)
    nonce_buf = ctypes.create_string_buffer(nonce, 12)
    aad_buf = ctypes.create_string_buffer(aad, len(aad))
    ct_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    tag_buf = ctypes.create_string_buffer(tag, 16)
    pt_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
    fin_buf = ctypes.create_string_buffer(16)

    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise RuntimeError("EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise RuntimeError("EVP_DecryptInit_ex cipher init failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, None) != 1:
            raise RuntimeError("EVP_CTRL_GCM_SET_IVLEN failed")
        if lib.EVP_DecryptInit_ex(ctx, None, None, ctypes.byref(key_buf), ctypes.byref(nonce_buf)) != 1:
            raise RuntimeError("EVP_DecryptInit_ex key/iv init failed")

        outlen = ctypes.c_int(0)
        if aad and lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outlen), ctypes.byref(aad_buf), len(aad)) != 1:
            raise RuntimeError("EVP_DecryptUpdate AAD failed")
        if lib.EVP_DecryptUpdate(ctx, ctypes.byref(pt_buf), ctypes.byref(outlen), ctypes.byref(ct_buf), len(ciphertext)) != 1:
            raise RuntimeError("EVP_DecryptUpdate ciphertext failed")
        n1 = outlen.value
        if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, ctypes.byref(tag_buf)) != 1:
            raise RuntimeError("EVP_CTRL_GCM_SET_TAG failed")
        fin_len = ctypes.c_int(0)
        if lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(fin_buf), ctypes.byref(fin_len)) != 1:
            raise ValueError("AES-256-GCM authentication tag verification failed")
        return pt_buf.raw[:n1] + fin_buf.raw[:fin_len.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)
        ctypes.memset(key_buf, 0, 32)
        ctypes.memset(pt_buf, 0, len(ciphertext) + 16)
        ctypes.memset(fin_buf, 0, 16)


def scrub_file(path: str) -> None:
    try:
        if os.path.isfile(path) and not os.path.islink(path):
            size = os.path.getsize(path)
            with open(path, "r+b") as fh:
                fh.seek(0)
                fh.write(b"\x00" * max(size, 64))
                fh.flush()
            os.unlink(path)
    except OSError:
        pass


endpoint = os.environ["NODE_BOOT_ENDPOINT"]
node_id = os.environ["NODE_BOOT_NODE_ID"]
bootstrap_nonce = os.environ["NODE_BOOT_NONCE"]
sev_dev = os.environ["NODE_BOOT_SEV_DEV"]
sev_cmd = os.environ["NODE_BOOT_SEV_CMD"]

tmp_base = "/run" if (os.path.isdir("/run") and os.access("/run", os.W_OK)) else None
work_dir = tempfile.mkdtemp(prefix="elektrine-boot-x25519-", dir=tmp_base)
os.chmod(work_dir, 0o700)
priv_pem = os.path.join(work_dir, "guest-x25519.pem")
peer_pem = os.path.join(work_dir, "server-x25519.pem")

try:
    os.umask(0o077)
    subprocess.check_call(
        ["openssl", "genpkey", "-algorithm", "X25519", "-out", priv_pem],
        stderr=subprocess.DEVNULL,
    )
    os.chmod(priv_pem, 0o600)

    pub_der = subprocess.check_output(
        ["openssl", "pkey", "-in", priv_pem, "-pubout", "-outform", "DER"],
        stderr=subprocess.DEVNULL,
    )
    if len(pub_der) != 44 or pub_der[:12] != X25519_SPKI_PREFIX:
        sys.stderr.write("invalid ephemeral X25519 public key DER\n")
        sys.exit(2)
    guest_pub_b64 = base64.b64encode(pub_der[12:44]).decode("ascii")

    report_binding = f"elektrine-node-bootstrap-v1:{node_id}:{bootstrap_nonce}:{guest_pub_b64}".encode("utf-8")
    report_data = hashlib.sha512(report_binding).digest()

    try:
        sev_report_b64 = obtain_sev_snp_report(sev_dev, sev_cmd, report_data)
    except Exception as exc:
        sys.stderr.write(f"SEV-SNP bootstrap report error: {exc}\n")
        sys.exit(2)

    req_body = json.dumps({
        "bootstrap_nonce": bootstrap_nonce,
        "x25519_public_key": guest_pub_b64,
        "sev_snp_report": sev_report_b64,
    }).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=req_body,
        method="POST",
        headers={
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
        sys.stderr.write(f"attested bootstrap HTTP {exc.code}\n")
        sys.exit(2 if 400 <= exc.code < 500 else 1)
    except Exception as exc:
        sys.stderr.write(f"attested bootstrap request failed: {exc}\n")
        sys.exit(1)

    if not (200 <= status < 300):
        sys.stderr.write(f"attested bootstrap unexpected status {status}\n")
        sys.exit(1)

    try:
        data = json.loads(body)
    except Exception as exc:
        sys.stderr.write(f"attested bootstrap invalid JSON: {exc}\n")
        sys.exit(2)

    if not isinstance(data, dict) or data.get("ok") is False:
        sys.stderr.write("attested bootstrap response rejected\n")
        sys.exit(2)

    box = data
    if box.get("version") != "node-bootstrap-box-v1":
        for nested_key in ("encrypted_node_env", "bootstrap_box", "box", "envelope"):
            cand = data.get(nested_key)
            if isinstance(cand, dict) and cand.get("version") == "node-bootstrap-box-v1":
                box = cand
                break

    if box.get("version") != "node-bootstrap-box-v1":
        sys.stderr.write("attested bootstrap response missing node-bootstrap-box-v1 envelope\n")
        sys.exit(2)

    try:
        server_pub = base64.b64decode(box["server_x25519_public_key"], validate=True)
        nonce = base64.b64decode(box["nonce"], validate=True)
        ciphertext = base64.b64decode(box["ciphertext"], validate=True)
        tag = base64.b64decode(box["tag"], validate=True)
    except Exception as exc:
        sys.stderr.write(f"attested bootstrap malformed box fields: {exc}\n")
        sys.exit(2)

    if len(server_pub) != 32 or server_pub == (b"\x00" * 32):
        sys.stderr.write("attested bootstrap invalid server X25519 public key\n")
        sys.exit(2)
    if len(nonce) != 12 or len(tag) != 16 or not ciphertext:
        sys.stderr.write("attested bootstrap invalid AES-GCM nonce/tag/ciphertext\n")
        sys.exit(2)

    peer_b64 = base64.b64encode(X25519_SPKI_PREFIX + server_pub).decode("ascii")
    with open(peer_pem, "w", encoding="utf-8") as fh:
        fh.write(f"-----BEGIN PUBLIC KEY-----\n{peer_b64}\n-----END PUBLIC KEY-----\n")
    os.chmod(peer_pem, 0o600)

    shared = subprocess.check_output(
        ["openssl", "pkeyutl", "-derive", "-inkey", priv_pem, "-peerkey", peer_pem],
        stderr=subprocess.DEVNULL,
    )
    if len(shared) != 32 or shared == (b"\x00" * 32):
        sys.stderr.write("attested bootstrap rejected low-order X25519 shared secret\n")
        sys.exit(2)

    aad = f"elektrine-node-bootstrap-v1:{node_id}:{bootstrap_nonce}".encode("utf-8")
    salt = hashlib.sha256(aad).digest()
    info = b"elektrine-node-bootstrap-env-v1"
    prk = hmac.new(salt, shared, hashlib.sha256).digest()
    aes_key = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()

    try:
        plaintext = aes_256_gcm_decrypt(aes_key, nonce, ciphertext, tag, aad)
    except Exception as exc:
        sys.stderr.write(f"attested bootstrap decryption failed: {exc}\n")
        sys.exit(2)

    try:
        node_env = plaintext.decode("utf-8")
    except UnicodeDecodeError:
        sys.stderr.write("attested bootstrap decrypted payload is not valid UTF-8\n")
        sys.exit(2)

    if not node_env.strip() or "\x00" in node_env:
        sys.stderr.write("attested bootstrap decrypted empty or NUL node_env\n")
        sys.exit(2)

    sys.stdout.write(node_env.rstrip("\r\n"))
finally:
    scrub_file(priv_pem)
    scrub_file(peer_pem)
    shutil.rmtree(work_dir, ignore_errors=True)
PY
      )" || rc=$?
    else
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
    fi

    if [[ "$rc" -eq 0 && -n "$node_env" ]]; then
      _write_atomic "$env_file" 0600 "$node_env"
      echo "elektrine-node-bootstrap: bootstrapped ${env_file} from ${control_plane} for ${node_id} (mode=${boot_mode})"
      return 0
    fi

    if [[ "$rc" -eq 2 || "$attempt" -ge "$max_attempts" ]]; then
      echo "elektrine-node-bootstrap: ERROR cmdline bootstrap failed for ${node_id} (mode=${boot_mode}, attempt ${attempt}/${max_attempts})" >&2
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
  NODE_PUBLIC_IFACE=""
  NODE_TLS_CERT_SHA256=""
  NODE_HEARTBEAT_INTERVAL_SECS="60"
  NODE_KT_WITNESS_PUBLIC_KEY=""
  NODE_WG_PUBLIC_KEY=""
  NODE_ONION_ADDRESS=""
  EDGE_SITE_TOKEN=""
  EDGE_SITE_HMAC_SECRET=""
  EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=""
  EDGE_OHTTP_GATEWAY_URL=""
  MAID_SERVER_ID=""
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
      NODE_KT_WITNESS_PUBLIC_KEY) NODE_KT_WITNESS_PUBLIC_KEY="$val" ;;
      NODE_MONARCH_R255_PUBKEY_HEX) NODE_MONARCH_R255_PUBKEY_HEX="$val" ;;
      NODE_WG_PUBLIC_KEY) NODE_WG_PUBLIC_KEY="$val" ;;
      NODE_ONION_ADDRESS) NODE_ONION_ADDRESS="$val" ;;
      EDGE_SITE_TOKEN) EDGE_SITE_TOKEN="$val" ;;
      EDGE_SITE_HMAC_SECRET) EDGE_SITE_HMAC_SECRET="$val" ;;
      EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX) EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX="$val" ;;
      EDGE_OHTTP_GATEWAY_URL) EDGE_OHTTP_GATEWAY_URL="$val" ;;
      MAID_SERVER_ID) MAID_SERVER_ID="$val" ;;
      MAID_FLEET_REGISTRATION_KEY) MAID_FLEET_REGISTRATION_KEY="$val" ;;
      KT_WITNESS_LOG_ORIGIN) KT_WITNESS_LOG_ORIGIN="$val" ;;
      KT_WITNESS_LOG_PUBKEY) KT_WITNESS_LOG_PUBKEY="$val" ;;
      *)
        echo "elektrine-node-bootstrap: ERROR unknown key in ${env_file}: ${key}" >&2
        return 1
        ;;
    esac
  done < "$env_file"

  if [[ -n "$MAID_SERVER_ID" && ! "$MAID_SERVER_ID" =~ ^[1-9][0-9]*$ ]]; then
    echo "elektrine-node-bootstrap: ERROR invalid MAID_SERVER_ID: ${MAID_SERVER_ID}" >&2
    return 1
  fi

  if [[ -n "$NODE_ONION_ADDRESS" ]]; then
    NODE_ONION_ADDRESS="$(_trim_lower "$NODE_ONION_ADDRESS")"
    if [[ ! "$NODE_ONION_ADDRESS" =~ ^[a-z2-7]{56}\.onion$ ]]; then
      echo "elektrine-node-bootstrap: ERROR invalid NODE_ONION_ADDRESS" >&2
      return 1
    fi
  fi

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

ensure_ephemeral_node_tls_cert() {
  local force_rotate="${1:-0}"
  local tls_dir="${NODE_TLS_DIR:-${NODE_RUN_DIR}/tls}"
  local cert_path="${tls_dir}/fullchain.pem"
  local key_path="${tls_dir}/privkey.pem"
  local cert_days="${NODE_TLS_CERT_DAYS:-30}"
  if [[ "$force_rotate" != "1" && -s "$cert_path" && -s "$key_path" ]]; then
    return 0
  fi
  mkdir -p "$tls_dir"
  chmod 0750 "$tls_dir"
  chown 0:10001 "$tls_dir" 2>/dev/null || true
  local cn="${NODE_HOSTNAME:-node.elektrine.com}"
  local san="DNS:${cn}"
  if [[ -n "${NODE_CUSTOM_DOMAIN:-}" && "${NODE_CUSTOM_DOMAIN}" != "$cn" ]]; then
    san="${san},DNS:${NODE_CUSTOM_DOMAIN}"
  fi
  local tmp_cert="${cert_path}.tmp.$$"
  local tmp_key="${key_path}.tmp.$$"
  umask 077
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days "$cert_days" \
    -subj "/CN=${cn}" \
    -addext "subjectAltName=${san}" \
    -keyout "$tmp_key" \
    -out "$tmp_cert" >/dev/null 2>&1
  chmod 0640 "$tmp_cert" "$tmp_key"
  chown 0:10001 "$tmp_cert" "$tmp_key" 2>/dev/null || true
  mv -f "$tmp_key" "$key_path"
  mv -f "$tmp_cert" "$cert_path"
}

rotate_ephemeral_node_tls_cert_if_needed() {
  local force_rotate="${1:-0}"
  local has_mta=0 has_kt=0 has_monarch=0
  role_enabled "$NODE_ROLES" "mta_relay" && has_mta=1
  role_enabled "$NODE_ROLES" "kt_witness" && has_kt=1
  role_enabled "$NODE_ROLES" "monarch_oracle" && has_monarch=1
  if [[ "$has_mta" -eq 0 && "$has_kt" -eq 0 && "$has_monarch" -eq 0 ]]; then
    return 0
  fi

  local synced_cert="${NODE_SYNCED_TLS_CERT:-/opt/elektrine/certs/elektrine.com.fullchain.pem}"
  local synced_key="${NODE_SYNCED_TLS_KEY:-/opt/elektrine/certs/elektrine.com.key.pem}"
  if [[ -s "$synced_cert" && -s "$synced_key" && ! -L "$synced_cert" && ! -L "$synced_key" ]]; then
    return 0
  fi

  local tls_dir="${NODE_TLS_DIR:-${NODE_RUN_DIR}/tls}"
  local cert_path="${tls_dir}/fullchain.pem"
  local key_path="${tls_dir}/privkey.pem"
  local rotate_within_secs="${NODE_TLS_ROTATE_WITHIN_SECS:-864000}"

  local needs_rotate=0
  if [[ "$force_rotate" == "1" || ! -s "$cert_path" || ! -s "$key_path" ]]; then
    needs_rotate=1
  elif command -v openssl >/dev/null 2>&1; then
    if ! openssl x509 -checkend "$rotate_within_secs" -noout -in "$cert_path" >/dev/null 2>&1; then
      needs_rotate=1
    fi
  fi

  [[ "$needs_rotate" -eq 0 ]] && return 0

  ensure_ephemeral_node_tls_cert 1
  NODE_TLS_CERT_SHA256="$(_cert_sha256_hex "$cert_path" || true)"
  NODE_TLS_SPKI_SHA256="$(_cert_spki_sha256_hex "$cert_path" || true)"

  if command -v systemctl >/dev/null 2>&1; then
    systemctl restart --no-block elektrine-node-control-tls.service 2>/dev/null || true
    if [[ "$has_mta" -eq 1 ]]; then
      systemctl restart --no-block elektrine-mta-inbound.service 2>/dev/null || true
    fi
  fi

  if [[ "${NODE_TLS_SKIP_REATTEST:-0}" != "1" ]]; then
    collect_live_role_keys
    post_node_attestation
  fi
}

configure_role_runtime_env() {
  mkdir -p "$NODE_ROLE_ENV_DIR"
  chmod 0750 "$NODE_ROLE_ENV_DIR"
  chown 0:10001 "$NODE_ROLE_ENV_DIR" 2>/dev/null || true

  local has_mta=0 has_kt=0 has_monarch=0 has_edge=0 has_ohttp=0
  role_enabled "$NODE_ROLES" "mta_relay" && has_mta=1
  role_enabled "$NODE_ROLES" "kt_witness" && has_kt=1
  role_enabled "$NODE_ROLES" "monarch_oracle" && has_monarch=1
  role_enabled "$NODE_ROLES" "edge_proxy" && has_edge=1
  role_enabled "$NODE_ROLES" "ohttp_relay" && has_ohttp=1

  local tls_cert="" tls_key=""
  NODE_TLS_CERT_SHA256=""
  NODE_TLS_SPKI_SHA256=""
  if [[ "$has_mta" -eq 1 || "$has_kt" -eq 1 || "$has_monarch" -eq 1 ]]; then
    local synced_cert="${NODE_SYNCED_TLS_CERT:-/opt/elektrine/certs/elektrine.com.fullchain.pem}"
    local synced_key="${NODE_SYNCED_TLS_KEY:-/opt/elektrine/certs/elektrine.com.key.pem}"
    if [[ -s "$synced_cert" && -s "$synced_key" && ! -L "$synced_cert" && ! -L "$synced_key" ]]; then
      tls_cert="$synced_cert"
      tls_key="$synced_key"
    else
      ensure_ephemeral_node_tls_cert
      local tls_dir="${NODE_TLS_DIR:-${NODE_RUN_DIR}/tls}"
      tls_cert="${tls_dir}/fullchain.pem"
      tls_key="${tls_dir}/privkey.pem"
    fi
    if [[ -s "$tls_cert" ]]; then
      NODE_TLS_CERT_SHA256="$(_cert_sha256_hex "$tls_cert" || true)"
      NODE_TLS_SPKI_SHA256="$(_cert_spki_sha256_hex "$tls_cert" || true)"
    fi
  fi

  if [[ "$has_mta" -eq 1 ]]; then
    local mta_env="${NODE_ROLE_ENV_DIR}/mta.env"
    local rspamd_socket=""
    if [[ "$(normalize_bool "${NODE_RSPAMD_ENABLED:-false}")" == "true" ]]; then
      rspamd_socket="/run/elektrine/rspamd.sock"
    fi
    local mta_body
    mta_body="PHOENIX_BASE_URL=${ELEKTRINE_API_BASE_URL%/}
MTA_WEBHOOK_URL=${ELEKTRINE_API_BASE_URL%/}/api/mta/inbound
PHOENIX_API_KEY=${NODE_WEBHOOK_SECRET:-$NODE_API_KEY}
MTA_INBOUND_API_KEY=${NODE_API_KEY}
MTA_OUTBOUND_API_KEY=${NODE_API_KEY}
ELEKTRINE_MX_HOSTNAME=${NODE_HOSTNAME}
ELEKTRINE_MX_ROLE=dedicated
ELEKTRINE_PRIMARY_DOMAIN=${NODE_CUSTOM_DOMAIN:-$NODE_HOSTNAME}
ELEKTRINE_RSPAMD_SOCKET=${rspamd_socket}
ELEKTRINE_TLS_CERT=${tls_cert}
ELEKTRINE_TLS_KEY=${tls_key}"
    _write_atomic "$mta_env" 0600 "$mta_body"
  fi

  if role_enabled "$NODE_ROLES" "edge_proxy" || role_enabled "$NODE_ROLES" "ohttp_relay"; then
    local edge_env="${NODE_ROLE_ENV_DIR}/edge.env"
    local edge_ohttp_gw="${EDGE_OHTTP_GATEWAY_URL:-https://${NODE_CONTROL_PLANE_HOST:-elektrine.com}/api/ohttp}"
    local edge_token="${EDGE_SITE_TOKEN:-$NODE_API_KEY}"
    local edge_body
    edge_body="EDGE_SITE_NAME=${NODE_HOSTNAME}
EDGE_CONTROL_PLANE_URL=${ELEKTRINE_API_BASE_URL%/}
EDGE_SITE_TOKEN=${edge_token}
EDGE_OHTTP_GATEWAY_URL=${edge_ohttp_gw}
EDGE_EXTRA_TLS_DOMAINS=${NODE_HOSTNAME}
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

  if role_enabled "$NODE_ROLES" "maid_exit" || role_enabled "$NODE_ROLES" "maid_entry"; then
    local maid_env="${NODE_ROLE_ENV_DIR}/maid.env"
    local maid_mode="exit"
    if role_enabled "$NODE_ROLES" "maid_entry" && ! role_enabled "$NODE_ROLES" "maid_exit"; then
      maid_mode="entry"
    fi
    local maid_body
    maid_body="CONTROL_PLANE_URL=${ELEKTRINE_API_BASE_URL%/}
NODE_NAME=${NODE_HOSTNAME}
ENDPOINT_HOST=${NODE_HOSTNAME}
LISTEN_PORT=51820
MAID_NODE_MODE=${maid_mode}
DNS_FILTERING_RELAY=1
API_KEY=${NODE_API_KEY}"
    if [[ -n "${MAID_SERVER_ID:-}" ]]; then
      maid_body="${maid_body}
SERVER_ID=${MAID_SERVER_ID}"
    fi
    if [[ -n "${MAID_FLEET_REGISTRATION_KEY:-}" ]]; then
      maid_body="${maid_body}
MAID_FLEET_REGISTRATION_KEY=${MAID_FLEET_REGISTRATION_KEY}"
    fi
    _write_atomic "$maid_env" 0600 "$maid_body"
  fi

  if role_enabled "$NODE_ROLES" "dns_secondary"; then
    local dns_env="${NODE_ROLE_ENV_DIR}/dns-mirror.env"
    local pub_iface="${NODE_PUBLIC_IFACE:-$(detect_public_iface)}"
    local pub_v4="" pub_v6=""
    if command -v ip >/dev/null 2>&1; then
      pub_v4="$(ip -4 -o addr show dev "$pub_iface" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"
      pub_v6="$(ip -6 -o addr show dev "$pub_iface" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"
    fi
    local dns_body
    dns_body="DNS_MIRROR_CONTROL_PLANE_URL=${ELEKTRINE_API_BASE_URL%/}
DNS_MIRROR_NODE_PUBLIC_ID=${NODE_PUBLIC_ID}
DNS_MIRROR_API_KEY=${NODE_API_KEY}
DNS_MIRROR_PRODUCTION=1
DNS_MIRROR_POLL_INTERVAL_SECS=30"
    if [[ -n "${EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX:-}" ]]; then
      dns_body="${dns_body}
DNS_MIRROR_ED25519_PUBKEY_HEX=${EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX}"
    fi
    if [[ -n "$pub_v4" ]]; then
      dns_body="${dns_body}
DNS_MIRROR_LISTEN_V4=${pub_v4}:53"
    else
      dns_body="${dns_body}
DNS_MIRROR_LISTEN_V4=0.0.0.0:53"
    fi
    if [[ -n "$pub_v6" ]]; then
      dns_body="${dns_body}
DNS_MIRROR_LISTEN_V6=[${pub_v6}]:53"
    fi
    _write_atomic "$dns_env" 0640 "$dns_body"
    chown 0:10001 "$dns_env" 2>/dev/null || true
  fi

  if [[ "$has_kt" -eq 1 ]]; then
    local kt_env="${NODE_ROLE_ENV_DIR}/kt-witness.env"
    local kt_body
    kt_body="KT_WITNESS_NAME=${NODE_HOSTNAME}
KT_WITNESS_LISTEN=127.0.0.1:8090"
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

  if [[ "$has_monarch" -eq 1 ]]; then
    local monarch_env="${NODE_ROLE_ENV_DIR}/monarch.env"
    local monarch_body
    monarch_body="ELEKTRINE_ORACLE_ONLY=1
ELEKTRINE_MONARCH_EPHEMERAL_R255=1
MONARCH_LISTEN=127.0.0.1:18081
MONARCH_ORACLE_API_KEY=${NODE_API_KEY}
MONARCH_ADMIN_API_KEY=${NODE_WEBHOOK_SECRET:-$NODE_API_KEY}
ELEKTRINE_HTTP_REQUIRE_HMAC=1"
    _write_atomic "$monarch_env" 0600 "$monarch_body"
  fi

  if [[ "$has_mta" -eq 1 || "$has_kt" -eq 1 || "$has_monarch" -eq 1 ]]; then
    local caddy_dir="${NODE_CONTROL_CADDY_SNIPPET_DIR:-${NODE_CADDY_SNIPPET_DIR:-${NODE_RUN_DIR}/caddy-control}}"
    mkdir -p "$caddy_dir"
    chmod 0750 "$caddy_dir"
    chown 0:10001 "$caddy_dir" 2>/dev/null || true
    local control_globals="{
  admin off
  auto_https off
  log {
    output discard
  }
}

"
    local caddy_snippet=""
    if [[ "$has_mta" -eq 1 && "$has_kt" -eq 1 && "$has_monarch" -eq 1 ]]; then
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  @kt_paths path /add-checkpoint /pubkey /attestation
  handle @kt_paths {
    reverse_proxy 127.0.0.1:8090
  }
  @monarch_paths path /oracle /oracle/* /v1/oracle/* /api/v1/blind/*
  handle @monarch_paths {
    reverse_proxy 127.0.0.1:18081
  }
  handle /monarch/status {
    rewrite * /status
    reverse_proxy 127.0.0.1:18081
  }
  handle {
    reverse_proxy 127.0.0.1:18080
  }
}"
    elif [[ "$has_mta" -eq 1 && "$has_kt" -eq 1 ]]; then
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  @kt_paths path /add-checkpoint /pubkey /attestation
  handle @kt_paths {
    reverse_proxy 127.0.0.1:8090
  }
  handle {
    reverse_proxy 127.0.0.1:18080
  }
}"
    elif [[ "$has_mta" -eq 1 && "$has_monarch" -eq 1 ]]; then
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  @monarch_paths path /oracle /oracle/* /v1/oracle/* /api/v1/blind/*
  handle @monarch_paths {
    reverse_proxy 127.0.0.1:18081
  }
  handle /monarch/status {
    rewrite * /status
    reverse_proxy 127.0.0.1:18081
  }
  handle {
    reverse_proxy 127.0.0.1:18080
  }
}"
    elif [[ "$has_kt" -eq 1 && "$has_monarch" -eq 1 ]]; then
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  @kt_paths path /add-checkpoint /pubkey /attestation
  handle @kt_paths {
    reverse_proxy 127.0.0.1:8090
  }
  handle {
    reverse_proxy 127.0.0.1:18081
  }
}"
    elif [[ "$has_mta" -eq 1 ]]; then
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  reverse_proxy 127.0.0.1:18080
}"
    elif [[ "$has_kt" -eq 1 ]]; then
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  reverse_proxy 127.0.0.1:8090
}"
    else
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  reverse_proxy 127.0.0.1:18081
}"
    fi
    _write_atomic "${caddy_dir}/node-8443.caddy" 0640 "$caddy_snippet"
    chown 0:10001 "${caddy_dir}/node-8443.caddy" 2>/dev/null || true
  fi

  local edge_caddy_dir="${NODE_CADDY_SNIPPET_DIR:-${NODE_RUN_DIR}/caddy}"
  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
    mkdir -p "$edge_caddy_dir"
    chmod 0750 "$edge_caddy_dir"
    chown 0:10001 "$edge_caddy_dir" 2>/dev/null || true
    local dns_issuer_block=""
    if [[ -n "${EDGE_SITE_TOKEN:-}" ]]; then
      dns_issuer_block="    issuer acme {
      dns elektrine
      propagation_delay 5s
      propagation_timeout 90s
    }
"
    fi
    local node_host_block=""
    if [[ -n "${NODE_HOSTNAME:-}" ]]; then
      node_host_block="https://${NODE_HOSTNAME}:18443 {
  bind 127.0.0.1
  tls {
${dns_issuer_block}    issuer acme {
      disable_tlsalpn_challenge
    }
  }
  log {
    output discard
  }
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*
  respond @internal_edge 403
  reverse_proxy 127.0.0.1:18082 {
    header_up Host {host}
    header_up X-Forwarded-Proto https
    header_up X-Elektrine-Edge-Local-Port {remote_port}
    header_up -X-Elektrine-Edge-Proxy
    header_up -X-Elektrine-Edge-Source
    header_up -X-Elektrine-Edge-Source-Auth
  }
}

"
    fi
    local edge_caddy_snippet=":80 {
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

${node_host_block}https://:18443 {
  bind 127.0.0.1
  tls {
    on_demand
${dns_issuer_block}    issuer acme {
      disable_tlsalpn_challenge
    }
  }
  log {
    output discard
  }
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*
  respond @internal_edge 403
  reverse_proxy 127.0.0.1:18082 {
    header_up Host {host}
    header_up X-Forwarded-Proto https
    header_up X-Elektrine-Edge-Local-Port {remote_port}
    header_up -X-Elektrine-Edge-Proxy
    header_up -X-Elektrine-Edge-Source
    header_up -X-Elektrine-Edge-Source-Auth
  }
}

import /run/elektrine-edge/certs/platform-tls*.caddy"
    _write_atomic "${edge_caddy_dir}/node-edge.caddy" 0640 "$edge_caddy_snippet"
    chown 0:10001 "${edge_caddy_dir}/node-edge.caddy" 2>/dev/null || true
  else
    rm -f "${edge_caddy_dir}/node-edge.caddy"
  fi
}

apply_node_firewall() {
  local iface="${NODE_PUBLIC_IFACE:-}"
  if [[ -z "$iface" ]]; then
    iface="$(detect_public_iface)"
  fi
  NODE_PUBLIC_IFACE="$iface"
  echo "elektrine-node-bootstrap: applying nftables firewall on interface ${iface}"
  local rules
  rules="$(render_nftables_rules "$NODE_ROLES" "$iface")" || return 1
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

wait_for_role_units() {
  local timeout_secs="${NODE_UNIT_WAIT_SECS:-15}"
  local -a service_units=()
  local unit
  while IFS= read -r unit; do
    [[ -z "$unit" ]] && continue
    case "$unit" in
      *.service) service_units+=("$unit") ;;
    esac
  done < <(resolve_role_units "$NODE_ROLES" "$NODE_RSPAMD_ENABLED")

  [[ "${#service_units[@]}" -eq 0 ]] && return 0
  command -v systemctl >/dev/null 2>&1 || return 0

  local elapsed=0 all_active=0
  while [[ "$elapsed" -lt "$timeout_secs" ]]; do
    all_active=1
    for unit in "${service_units[@]}"; do
      if ! systemctl is-active --quiet "$unit" 2>/dev/null; then
        all_active=0
        break
      fi
    done
    if [[ "$all_active" -eq 1 ]]; then
      return 0
    fi
    sleep 1
    elapsed=$(( elapsed + 1 ))
  done
  echo "elektrine-node-bootstrap: notice continuing after ${timeout_secs}s wait for role units" >&2
  return 0
}

collect_live_role_keys() {
  local wait_secs="${NODE_KEY_WAIT_SECS:-5}"
  local elapsed=0

  if role_enabled "$NODE_ROLES" "kt_witness" && [[ -z "${NODE_KT_WITNESS_PUBLIC_KEY:-}" ]]; then
    local kt_url="${NODE_KT_WITNESS_LOCAL_URL:-http://127.0.0.1:8090/pubkey}"
    elapsed=0
    while true; do
      local kt_json=""
      kt_json="$(curl -fsS --max-time 3 "$kt_url" 2>/dev/null || true)"
      if [[ -n "$kt_json" ]]; then
        local parsed_kt=""
        parsed_kt="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print((d.get("public_key_b64") or "").strip())' "$kt_json" 2>/dev/null || true)"
        if [[ -n "$parsed_kt" ]]; then
          NODE_KT_WITNESS_PUBLIC_KEY="$parsed_kt"
          break
        fi
      fi
      [[ "$elapsed" -ge "$wait_secs" ]] && break
      sleep 1
      elapsed=$(( elapsed + 1 ))
    done
  fi

  if (role_enabled "$NODE_ROLES" "maid_exit" || role_enabled "$NODE_ROLES" "maid_entry") && [[ -z "${NODE_WG_PUBLIC_KEY:-}" ]]; then
    if command -v wg >/dev/null 2>&1; then
      elapsed=0
      while true; do
        local wg_pub=""
        wg_pub="$(wg show wg0 public-key 2>/dev/null | tr -d '[:space:]' || true)"
        if [[ -z "$wg_pub" && -r /run/elektrine-maid/wg-private.key ]]; then
          wg_pub="$(wg pubkey < /run/elektrine-maid/wg-private.key 2>/dev/null | tr -d '[:space:]' || true)"
        fi
        if [[ -n "$wg_pub" ]]; then
          NODE_WG_PUBLIC_KEY="$wg_pub"
          break
        fi
        [[ "$elapsed" -ge "$wait_secs" ]] && break
        sleep 1
        elapsed=$(( elapsed + 1 ))
      done
    fi
  fi

  if role_enabled "$NODE_ROLES" "monarch_oracle" && [[ -z "${NODE_MONARCH_R255_PUBKEY_HEX:-}" ]]; then
    local monarch_url="${NODE_MONARCH_LOCAL_STATUS_URL:-http://127.0.0.1:18081/status}"
    elapsed=0
    while true; do
      local parsed_monarch=""
      parsed_monarch="$(
        MONARCH_STATUS_URL="$monarch_url" \
        MONARCH_API_KEY="${NODE_API_KEY:-}" \
        python3 - <<'PY' 2>/dev/null || true
import hashlib, hmac, json, os, secrets, time, urllib.request, urllib.parse
url = os.environ["MONARCH_STATUS_URL"]
key = os.environ.get("MONARCH_API_KEY", "").encode("utf-8")
parsed = urllib.parse.urlsplit(url)
target = parsed.path + (("?" + parsed.query) if parsed.query else "")
ts = str(int(time.time()))
nonce = secrets.token_hex(16)
body_hash = hashlib.sha256(b"").hexdigest()
canonical = f"GET\n{target}\n{ts}\n{nonce}\n{body_hash}".encode("utf-8")
sig = hmac.new(key, canonical, hashlib.sha256).hexdigest()
req = urllib.request.Request(
    url,
    headers={
        "X-API-Key": key.decode("utf-8"),
        "X-Elektrine-Timestamp": ts,
        "X-Elektrine-Nonce": nonce,
        "X-Elektrine-Signature": sig,
    },
    method="GET",
)
with urllib.request.urlopen(req, timeout=3) as resp:
    data = json.loads(resp.read().decode("utf-8"))
pub = (data.get("monarch_r255_pubkey_hex") or "").strip().lower()
if len(pub) == 64:
    print(pub)
PY
      )"
      if [[ -n "$parsed_monarch" ]]; then
        NODE_MONARCH_R255_PUBKEY_HEX="$parsed_monarch"
        break
      fi
      [[ "$elapsed" -ge "$wait_secs" ]] && break
      sleep 1
      elapsed=$(( elapsed + 1 ))
    done
  fi
}

post_node_attestation() {
  local endpoint="${ELEKTRINE_API_BASE_URL%/}/api/compute/${NODE_PUBLIC_ID}/attest"
  local attempt delay=2 payload
  for attempt in 1 2 3 4 5; do
    payload="$(NODE_ATT_WRITE_REPORT_DATA="$NODE_REPORT_DATA_FILE" build_attestation_metadata "$NODE_HOSTNAME" "$NODE_ROLES" "$NODE_RSPAMD_ENABLED")" || return 1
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
      wait_for_role_units
      collect_live_role_keys
      post_node_attestation

      if command -v systemctl >/dev/null 2>&1; then
        systemctl start --no-block elektrine-node-heartbeat.timer 2>/dev/null || true
      fi
      ;;
    attest)
      load_node_env "${NODE_ENV_PATH:-$NODE_ENV_FILE}"
      _write_atomic "$NODE_ROLE_MASK_FILE" 0644 "$NODE_COMPUTED_ROLE_MASK_DIGEST"
      collect_live_role_keys
      post_node_attestation
      ;;
    heartbeat)
      load_node_env "${NODE_ENV_PATH:-$NODE_ENV_FILE}"
      rotate_ephemeral_node_tls_cert_if_needed 0 || true
      post_node_heartbeat
      ;;
    rotate-tls)
      load_node_env "${NODE_ENV_PATH:-$NODE_ENV_FILE}"
      rotate_ephemeral_node_tls_cert_if_needed 1
      ;;
    *)
      echo "Usage: $0 [bootstrap|attest|heartbeat|rotate-tls]" >&2
      return 2
      ;;
  esac
}

if [[ "${NODE_BOOTSTRAP_LIB_ONLY:-0}" != "1" && "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
