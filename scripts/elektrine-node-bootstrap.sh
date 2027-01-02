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
UKI_SEAL_BIN="${UKI_SEAL_BIN:-/usr/local/bin/uki-seal}"
NODE_ATTESTATION_VERSION="dedicated-node-attest-v1"

_uki_seal_bin() {
  if [[ -n "${UKI_SEAL_BIN:-}" && -x "$UKI_SEAL_BIN" ]]; then
    printf '%s\n' "$UKI_SEAL_BIN"
    return 0
  fi
  if command -v uki-seal >/dev/null 2>&1; then
    command -v uki-seal
    return 0
  fi
  echo "elektrine-node-bootstrap: ERROR uki-seal binary not found (set UKI_SEAL_BIN)" >&2
  return 1
}

# -- Pure Utilities (Bash 3.2 & 5.x Compatible) ------------------------------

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

# Pure-bash RFC 2104 HMAC-SHA256 fallback (no secret bytes ever passed on CLI argv).
_hmac_sha256_stdin_fallback() {
  local key="$1"
  local msg="$2"
  local LC_ALL=C
  local key_hex=""
  if (( ${#key} > 64 )); then
    key_hex="$(printf '%s' "$key" | _sha256_hex_stdin)" || return 1
  else
    local i ch byte
    for (( i = 0; i < ${#key}; i++ )); do
      ch="${key:i:1}"
      printf -v byte '%02x' "'$ch"
      key_hex+="$byte"
    done
  fi
  local ipad_oct="" opad_oct=""
  local i=0 b oct
  while (( i < 64 )); do
    if (( i * 2 < ${#key_hex} )); then
      b=$(( 16#${key_hex:i*2:2} ))
    else
      b=0
    fi
    printf -v oct '\\%03o' "$(( b ^ 0x36 ))"
    ipad_oct+="$oct"
    printf -v oct '\\%03o' "$(( b ^ 0x5c ))"
    opad_oct+="$oct"
    i=$(( i + 1 ))
  done
  local inner_hex=""
  inner_hex="$({ printf "$ipad_oct"; printf '%s' "$msg"; } | _sha256_hex_stdin)" || return 1
  local inner_oct=""
  i=0
  while (( i < ${#inner_hex} )); do
    printf -v oct '\\%03o' "$(( 16#${inner_hex:i:2} ))"
    inner_oct+="$oct"
    i=$(( i + 2 ))
  done
  { printf "$opad_oct"; printf "$inner_oct"; } | _sha256_hex_stdin
}

# Derives a deterministic, domain-separated 256-bit role-scoped subkey from the
# node's master NODE_API_KEY so co-hosted daemons never hold the master token.
# Matches Elektrine.Compute.Bootstrap.derive_role_token/2 byte-for-byte.
# Never passes the master key on CLI argv (reads from UKI_HMAC_KEY env var).
_derive_role_token() {
  local master_key="$1"
  local role="$2"
  [[ -n "$master_key" && -n "$role" ]] || return 1
  local seal_bin="" derived=""
  if seal_bin="$(_uki_seal_bin 2>/dev/null)"; then
    if derived="$(printf '%s' "elektrine-node-role-key-v1:${role}" \
      | UKI_HMAC_KEY="$master_key" "$seal_bin" hmac-sha256 2>/dev/null)" \
      && [[ "$derived" =~ ^[0-9a-f]{64}$ ]]; then
      printf '%s\n' "$derived"
      return 0
    fi
  fi
  _hmac_sha256_stdin_fallback "$master_key" "elektrine-node-role-key-v1:${role}"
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
      maid_exit|maid_entry|mta_relay|edge_proxy|kt_witness|ohttp_relay|monarch_oracle|dns_secondary|arblarg_node|social_pds|ap_relay|mail_bridge)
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
# bit-for-bit (v1), or isolation-bound v2 when isolation_level /
# control_plane_admin_mode are supplied:
#   v1: "elektrine-node-roles-v1:<sorted_unique_lower_csv>:rspamd=<true|false>"
#   v2: "elektrine-node-roles-v2:<sorted_unique_lower_csv>:rspamd=<true|false>:isolation=<iso>:admin=<mode>"
compute_role_mask_digest() {
  local roles_csv="${1:-}"
  local rspamd_raw="${2:-false}"
  local isolation_raw="${3:-}"
  local admin_mode_raw="${4:-}"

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

  local iso_norm admin_norm
  iso_norm="$(_trim_lower "$isolation_raw")"
  admin_norm="$(_trim_lower "$admin_mode_raw")"

  local canonical
  if [[ -z "$iso_norm" && -z "$admin_norm" ]]; then
    canonical="elektrine-node-roles-v1:${sorted_csv}:rspamd=${rspamd_bool}"
  else
    [[ -z "$iso_norm" ]] && iso_norm="operator_managed_tee"
    [[ -z "$admin_norm" ]] && admin_norm="enabled"
    canonical="elektrine-node-roles-v2:${sorted_csv}:rspamd=${rspamd_bool}:isolation=${iso_norm}:admin=${admin_norm}"
  fi
  printf '%s' "$canonical" | _sha256_hex_stdin
}

# Computes the exact 64-byte AMD SEV-SNP REPORT_DATA (128 lowercase hex chars)
# matching Elektrine.Compute.expected_sev_snp_report_data/4 bit-for-bit.
compute_sev_snp_report_data_hex() {
  local pub_b64="${1:?missing public key base64}"
  local hostname="${2:?missing hostname}"
  local boot_id="${3:?missing boot_id}"
  local role_mask_digest="${4:?missing role_mask_digest}"

  local seal_bin=""
  seal_bin="$(_uki_seal_bin)" || return 1
  "$seal_bin" node-report-data "$pub_b64" "$hostname" "$boot_id" "$role_mask_digest"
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

  local has_maid=0 has_maid_entry=0 has_mta=0 has_edge=0 has_kt=0 has_ohttp=0 has_monarch=0 has_dns=0 has_arblarg=0 has_social=0 has_ap_relay=0 has_bridge=0
  role_enabled "$roles" "maid_exit" && has_maid=1
  role_enabled "$roles" "maid_entry" && has_maid_entry=1
  role_enabled "$roles" "mta_relay" && has_mta=1
  role_enabled "$roles" "edge_proxy" && has_edge=1
  role_enabled "$roles" "kt_witness" && has_kt=1
  role_enabled "$roles" "ohttp_relay" && has_ohttp=1
  role_enabled "$roles" "monarch_oracle" && has_monarch=1
  role_enabled "$roles" "dns_secondary" && has_dns=1
  role_enabled "$roles" "arblarg_node" && has_arblarg=1
  role_enabled "$roles" "social_pds" && has_social=1
  role_enabled "$roles" "ap_relay" && has_ap_relay=1
  role_enabled "$roles" "mail_bridge" && has_bridge=1

  local -a tcp_ports=()
  local -a udp_ports=()

  if [[ "$has_mta" -eq 1 ]]; then
    tcp_ports+=(25 8443)
  fi

  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 || "$has_arblarg" -eq 1 || "$has_social" -eq 1 || "$has_ap_relay" -eq 1 ]]; then
    tcp_ports+=(80 443)
    udp_ports+=(443)
  fi
  if [[ "$has_arblarg" -eq 1 && "$(normalize_bool "${ARBLARG_VOICE_RELAY:-false}")" == "true" ]]; then
    udp_ports+=(3478)
  fi
  # mail_bridge intentionally opens ZERO public ports (WireGuard/loopback only).
  : "$has_bridge"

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

  if [[ "$has_bridge" -eq 1 ]]; then
    cat <<'EOF'
    # mail_bridge: allow personal IMAP (:1143), SMTP (:1025), Setup UI (:8080), and
    # CalDAV/CardDAV (:8081) strictly over the encrypted WireGuard tunnel (never public).
    iifname "wg*" tcp dport { 1025, 1143, 8080, 8081 } accept
EOF
  fi

  cat <<'EOF'
    counter drop
  }

  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state invalid counter drop
    ct state established,related accept
    # Anti-spam hard firewall: ALWAYS block forwarded SMTP (TCP 25) from VPN clients
    # even when mta_relay is co-hosted (mta-outbound originates mail on output, never forward).
    tcp dport 25 counter drop
EOF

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
    # Prevent CGNAT mesh traffic leakage onto public interfaces.
    oifname != { "lo", "wg-mesh", "wg0" } ip daddr 100.64.0.0/10 counter drop
    # Output policy is accept (permits local Unbound recursive DNS on UDP/TCP 53).
    # Explicitly accept DoT TCP 853 as well.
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
  local has_edge=0 has_ohttp=0 has_mta=0 has_kt=0 has_monarch=0 has_dns=0 has_maid=0 has_maid_entry=0 has_arblarg=0 has_social=0 has_ap_relay=0 has_bridge=0 need_control_tls=0 need_edge_caddy=0
  role_enabled "$roles" "edge_proxy" && has_edge=1
  role_enabled "$roles" "ohttp_relay" && has_ohttp=1
  role_enabled "$roles" "mta_relay" && has_mta=1
  role_enabled "$roles" "kt_witness" && has_kt=1
  role_enabled "$roles" "monarch_oracle" && has_monarch=1
  role_enabled "$roles" "dns_secondary" && has_dns=1
  role_enabled "$roles" "maid_exit" && has_maid=1
  role_enabled "$roles" "maid_entry" && has_maid_entry=1
  role_enabled "$roles" "arblarg_node" && has_arblarg=1
  role_enabled "$roles" "social_pds" && has_social=1
  role_enabled "$roles" "ap_relay" && has_ap_relay=1
  role_enabled "$roles" "mail_bridge" && has_bridge=1
  if [[ "$has_mta" -eq 1 || "$has_kt" -eq 1 || "$has_monarch" -eq 1 ]]; then
    need_control_tls=1
  fi
  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 || "$has_arblarg" -eq 1 || "$has_social" -eq 1 || "$has_ap_relay" -eq 1 ]]; then
    need_edge_caddy=1
  fi

  if [[ "$has_mta" -eq 1 ]]; then
    # Spam, malware, DNSBL, and SPF/DKIM/DMARC filtering run natively in-process
    # inside mta-inbound / mta-outbound via pure-Rust mta-filter (no Rspamd unit).
    units+=(elektrine-mta-outbound.service elektrine-mta-inbound.service elektrine-seal-mta-state.timer)
  fi

  if [[ "$need_control_tls" -eq 1 ]]; then
    units+=(elektrine-node-control-tls.service)
  fi

  if [[ "$need_edge_caddy" -eq 1 ]]; then
    units+=(caddy.service elektrine-edge-seal-caddy-cache.timer)
  fi

  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
    units+=(elektrine-edge.service)
    if [[ "$has_edge" -eq 1 ]]; then
      units+=(elektrine-edge-export-ech.timer elektrine-edge-ingress.service)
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
    units+=(elektrine-monarch.service elektrine-seal-monarch-state.timer)
  fi

  if [[ "$has_arblarg" -eq 1 ]]; then
    units+=(elektrine-arblarg-node.service)
  fi

  if [[ "$has_social" -eq 1 ]]; then
    units+=(elektrine-social-pds.service)
  fi

  if [[ "$has_arblarg" -eq 1 || "$has_social" -eq 1 || "$has_bridge" -eq 1 ]]; then
    units+=(elektrine-seal-node-apps-state.timer elektrine-seal-node-apps-shutdown.service)
  fi

  if [[ "$has_ap_relay" -eq 1 ]]; then
    units+=(elektrine-ap-relay.service)
  fi

  if [[ "$has_bridge" -eq 1 ]]; then
    units+=(elektrine-mail-bridge.service)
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
  if role_enabled "$norm_roles" "arblarg_node" || role_enabled "$norm_roles" "social_pds" || role_enabled "$norm_roles" "ap_relay"; then
    candidate="${bin_dir}/elektrine-node-apps"
    [[ -f "$candidate" ]] && { printf '%s\n' "$candidate"; return 0; }
  fi
  if role_enabled "$norm_roles" "mail_bridge"; then
    candidate="${bin_dir}/elektrined"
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
  local seal_bin=""
  seal_bin="$(_uki_seal_bin)" || { printf 'false
'; return 0; }
  "$seal_bin" node-check-mlockall "$proc_root"
}

# Inspects /proc/[0-9]*/limits for running managed daemons (or /proc/self/limits
# / unmodified ulimit -c if no managed daemons are present) without mutating ulimit.
detect_rlimit_core_zero() {
  local proc_root="${NODE_PROC_ROOT:-/proc}"
  local checked="" seal_bin=""
  seal_bin="$(_uki_seal_bin)" || return 1
  checked="$("$seal_bin" node-check-rlimit-core "$proc_root")"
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
ensure_attestation_ed25519_key() {
  local key_pem="$1"
  if [[ -L "$key_pem" ]]; then
    echo "elektrine-node-bootstrap: ERROR refusing symlink attestation key ${key_pem}" >&2
    return 1
  fi
  if [[ -e "$key_pem" && ! -f "$key_pem" ]]; then
    echo "elektrine-node-bootstrap: ERROR attestation key path is not a regular file: ${key_pem}" >&2
    return 1
  fi
  if [[ ! -f "$key_pem" ]]; then
    local key_dir tmp_key
    key_dir="$(dirname "$key_pem")"
    mkdir -p "$key_dir"
    umask 077
    tmp_key="$(mktemp "${key_dir}/.attest-ed25519.tmp.XXXXXX")"
    chmod 0600 "$tmp_key"
    chown 0:0 "$tmp_key" 2>/dev/null || true
    openssl genpkey -algorithm ED25519 -out "$tmp_key" >/dev/null 2>&1 || {
      rm -f "$tmp_key"
      return 1
    }
    chmod 0600 "$tmp_key"
    chown 0:0 "$tmp_key" 2>/dev/null || true
    mv -f "$tmp_key" "$key_pem"
  else
    chmod 0600 "$key_pem"
    chown 0:0 "$key_pem" 2>/dev/null || true
  fi
}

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

  ensure_attestation_ed25519_key "$key_pem" || return 1

  local boot_id="${NODE_BOOT_ID:-}"
  if [[ -z "$boot_id" ]]; then
    if [[ -r /proc/sys/kernel/random/boot_id ]]; then
      boot_id="$(tr -d '[:space:]' < /proc/sys/kernel/random/boot_id)"
    else
      local seal_bin=""
      seal_bin="$(_uki_seal_bin)" || return 1
      boot_id="$("$seal_bin" node-uuid)" 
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

  local node_apps_seq=""
  local seq_file="${NODE_APPS_STATE_SEQ_FILE:-${NODE_RUN_DIR}/node-apps-state.seq}"
  if [[ -r "$seq_file" && ! -L "$seq_file" ]]; then
    node_apps_seq="$(tr -dc '0-9' < "$seq_file" 2>/dev/null || true)"
  fi

  local json_out="" seal_bin=""
  seal_bin="$(_uki_seal_bin)" || return 1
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
      NODE_ATT_NODE_APPS_STATE_SEQ="$node_apps_seq" \
      NODE_ATT_ISOLATION_LEVEL="${NODE_ISOLATION_LEVEL:-}" \
      NODE_ATT_CONTROL_PLANE_ADMIN_MODE="${NODE_CONTROL_PLANE_ADMIN_MODE:-}" \
      NODE_ATT_PROC_MOUNTS_FILE="$proc_mounts_file" \
      NODE_ATT_PROC_MEMINFO_FILE="$proc_meminfo_file" \
      NODE_ATT_PROC_NET_DIR="${NODE_PROC_NET_DIR:-${proc_root}/net}" \
      NODE_ATT_SHELL_ROOT="${NODE_SHELL_ROOT:-}" \
      NODE_ATT_REPORT_DATA_OUT="${NODE_ATT_WRITE_REPORT_DATA:-}" \
      "$seal_bin" node-build-attestation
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

  local node_apps_seq=""
  local seq_file="${NODE_APPS_STATE_SEQ_FILE:-${NODE_RUN_DIR}/node-apps-state.seq}"
  if [[ -r "$seq_file" && ! -L "$seq_file" ]]; then
    node_apps_seq="$(tr -dc '0-9' < "$seq_file" 2>/dev/null || true)"
  fi

  local seal_bin=""
  seal_bin="$(_uki_seal_bin)" || return 1
    NODE_HB_ROLES="$norm_roles" \
    NODE_HB_DIGEST="$role_mask_digest" \
    NODE_HB_UPTIME="$uptime_secs" \
    NODE_HB_ONION="$onion_address" \
    NODE_HB_ECH="$ech_cfg" \
    NODE_HB_OHTTP="$ohttp_cfg" \
    NODE_HB_NODE_APPS_STATE_SEQ="$node_apps_seq" \
    NODE_HB_NET_DIR="${NODE_SYS_CLASS_NET:-/sys/class/net}" \
    "$seal_bin" node-build-heartbeat
}

# -- Sealed node.env Loader --------------------------------------------------

# Computes the exact 64-byte AMD SEV-SNP REPORT_DATA (128 lowercase hex chars)
# for attestation-gated node bootstrap:
#   SHA-512("elektrine-node-bootstrap-v1:" || node_id || ":" || bootstrap_nonce || ":" || x25519_pub_b64)
compute_bootstrap_report_data_hex() {
  local node_id="${1:?missing node_id}"
  local bootstrap_nonce="${2:?missing bootstrap_nonce}"
  local x25519_pub_b64="${3:?missing x25519_pub_b64}"

  local seal_bin=""
  seal_bin="$(_uki_seal_bin)" || return 1
  "$seal_bin" node-bootstrap-report-data "$node_id" "$bootstrap_nonce" "$x25519_pub_b64"
}

# Fetches one-time node.env into RAM tmpfs using measured kernel cmdline parameters
# (`elektrine.node_id`, `elektrine.control_plane`, `elektrine.bootstrap_nonce`):
#   Generates an ephemeral X25519 keypair in RAM, binds it with node_id and
#   bootstrap_nonce into 64-byte SEV-SNP REPORT_DATA, requests a hardware
#   SEV-SNP attestation report, POSTs it to the origin, and AES-256-GCM
#   decrypts the returned `node-bootstrap-box-v1` envelope directly into 0600
#   RAM tmpfs `node.env` before scrubbing the ephemeral private key.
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
  local elektrine_https_re='^https://(api\.|origin\.)?elektrine\.com(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$'
  local loopback_re='^http://127\.0\.0\.1:[0-9]{1,5}(/[A-Za-z0-9._~/-]*)?$'
  local cp_ok=0
  if [[ "$control_plane" =~ $elektrine_https_re ]]; then
    cp_ok=1
  elif [[ ! -f /etc/elektrine-uki-native && "$control_plane" =~ $loopback_re ]]; then
    cp_ok=1
  fi
  if [[ -z "$control_plane" || "$cp_ok" -ne 1 ]]; then
    echo "elektrine-node-bootstrap: ERROR missing or disallowed elektrine.control_plane: ${control_plane}" >&2
    return 1
  fi

  local token_re='^[A-Za-z0-9._~+/=-]{8,255}$'
  if [[ -z "$bootstrap_nonce" || ! "$bootstrap_nonce" =~ $token_re ]]; then
    echo "elektrine-node-bootstrap: ERROR missing or invalid elektrine.bootstrap_nonce in ${cmdline_path}" >&2
    return 1
  fi

  local sev_dev="${NODE_SEV_GUEST_DEV:-/dev/sev-guest}"
  local sev_report_cmd="${NODE_SEV_SNP_REPORT_CMD:-}"
  if [[ ! -c "$sev_dev" && -z "$sev_report_cmd" ]]; then
    echo "elektrine-node-bootstrap: ERROR elektrine.bootstrap_nonce requires ${sev_dev} or NODE_SEV_SNP_REPORT_CMD" >&2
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
    local seal_bin=""
    seal_bin="$(_uki_seal_bin)" || return 1
    local boot_err_file=""
    boot_err_file="$(mktemp "${TMPDIR:-/tmp}/elektrine-boot-err.XXXXXX")"
    chmod 0600 "$boot_err_file"
    node_env="$(
      NODE_BOOT_ENDPOINT="$endpoint" \
      NODE_BOOT_NODE_ID="$node_id" \
      NODE_BOOT_NONCE="$bootstrap_nonce" \
      NODE_BOOT_SEV_DEV="$sev_dev" \
      NODE_BOOT_SEV_CMD="$sev_report_cmd" \
      "$seal_bin" node-attested-bootstrap 2>"$boot_err_file"
    )" || rc=$?
    local boot_err=""
    boot_err="$(cat "$boot_err_file" 2>/dev/null || true)"
    rm -f "$boot_err_file" || true

    if [[ "$rc" -eq 0 && -n "$node_env" ]]; then
      _write_atomic "$env_file" 0600 "$node_env"
      echo "elektrine-node-bootstrap: bootstrapped ${env_file} from ${control_plane} for ${node_id} (mode=attested)"
      if ! seal_node_env_to_raw_vault "$env_file"; then
        echo "elektrine-node-bootstrap: WARN failed to seal ${env_file} into ELKRAW01 secrets slot" >&2
      fi
      return 0
    fi

    if [[ "$rc" -eq 2 && "$boot_err" == *"HTTP 401"* ]]; then
      if restore_sealed_node_env_from_raw_vault "$env_file" "$node_id" "$cmdline_path"; then
        return 0
      fi
    fi

    if [[ -n "$boot_err" ]]; then
      printf '%s\n' "$boot_err" >&2
    fi

    if [[ "$rc" -eq 2 || "$attempt" -ge "$max_attempts" ]]; then
      echo "elektrine-node-bootstrap: ERROR cmdline bootstrap failed for ${node_id} (mode=attested, attempt ${attempt}/${max_attempts})" >&2
      return 1
    fi

    echo "elektrine-node-bootstrap: cmdline bootstrap attempt ${attempt}/${max_attempts} failed; retrying in ${delay}s" >&2
    sleep "$delay"
    delay=$(( delay * 2 ))
    attempt=$(( attempt + 1 ))
  done

  return 1
}

_resolve_node_raw_vault_dev() {
  local status_file="${UKI_MOUNT_STATUS_FILE:-${NODE_UKI_MOUNT_STATUS_FILE:-/run/elektrine-uki-mount.status}}"
  local raw_vault_dev=""
  local storage_mode=""
  if [[ -f "$status_file" && ! -L "$status_file" ]]; then
    raw_vault_dev="$(awk -F= '$1=="raw_vault_dev"{print $2; exit}' "$status_file" 2>/dev/null || true)"
    storage_mode="$(awk -F= '$1=="storage_mode"{print $2; exit}' "$status_file" 2>/dev/null || true)"
  fi
  if [[ -z "$raw_vault_dev" || "$storage_mode" == "cmdline-ram-only" || "$storage_mode" == "ram-only-no-disk" ]]; then
    return 1
  fi
  if [[ ! -b "$raw_vault_dev" ]]; then
    [[ "${NODE_ENV_SEAL_ALLOW_FILE_VAULT:-0}" == "1" && -f "$raw_vault_dev" && ! -L "$raw_vault_dev" ]] || return 1
  fi
  printf '%s\n' "$raw_vault_dev"
  return 0
}

# Hardware-seals a verified /run/elektrine/node.env (and optional .sig) into the
# ELKRAW01 `secrets` domain strictly on persistent/sealed-NVMe nodes with an
# initialized raw vault device. RAM-only nodes never persist node.env to disk.
seal_node_env_to_raw_vault() {
  local env_file="${1:-${NODE_ENV_PATH:-$NODE_ENV_FILE}}"
  if [[ "${NODE_PERSIST_ENV_SEAL:-1}" == "0" ]]; then
    return 0
  fi
  if [[ -L "$env_file" || ! -f "$env_file" ]]; then
    return 1
  fi

  local raw_vault_dev=""
  if ! raw_vault_dev="$(_resolve_node_raw_vault_dev)"; then
    return 0
  fi

  local sev_dev="${NODE_SEV_GUEST_DEV:-/dev/sev-guest}"
  if [[ ! -c "$sev_dev" && "${NODE_ENV_SEAL_ALLOW_FILE_VAULT:-0}" != "1" ]]; then
    return 0
  fi

  local seal_bin=""
  seal_bin="$(_uki_seal_bin 2>/dev/null || true)"
  if [[ -z "$seal_bin" || ! -x "$seal_bin" ]]; then
    return 0
  fi

  if ! "$seal_bin" node-verify-env --input "$env_file" >/dev/null 2>&1; then
    echo "elektrine-node-bootstrap: ERROR refusing to seal unverified ${env_file}" >&2
    return 1
  fi

  local stage_dir=""
  stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-node-env-seal.XXXXXX")"
  chmod 0700 "$stage_dir"
  mkdir -p "${stage_dir}/run/elektrine"
  chmod 0700 "${stage_dir}/run" "${stage_dir}/run/elektrine"
  cp "$env_file" "${stage_dir}/run/elektrine/node.env"
  chmod 0600 "${stage_dir}/run/elektrine/node.env"
  if [[ -f "${env_file}.sig" && ! -L "${env_file}.sig" ]]; then
    cp "${env_file}.sig" "${stage_dir}/run/elektrine/node.env.sig"
    chmod 0600 "${stage_dir}/run/elektrine/node.env.sig"
  fi

  local seq_file="${NODE_SECRETS_SEQ_FILE:-${NODE_RUN_DIR}/secrets.seq}"
  mkdir -p "$(dirname "$seq_file")"
  local rc=0
  "$seal_bin" raw-seal \
    --device "$raw_vault_dev" \
    --domain secrets \
    --src-dir "$stage_dir" \
    --seq-file "$seq_file" >/dev/null 2>&1 || rc=$?
  rm -rf "$stage_dir" || true

  if [[ "$rc" -ne 0 ]]; then
    return "$rc"
  fi
  echo "elektrine-node-bootstrap: sealed verified ${env_file} into ELKRAW01 secrets slot on ${raw_vault_dev}"
  return 0
}

# Restores a previously sealed node.env from the ELKRAW01 `secrets` slot on
# persistent/sealed-NVMe nodes when an unplanned reboot hits HTTP 401 on an
# already-consumed one-time bootstrap_nonce. Fails closed on RAM-only nodes,
# verification errors, or NODE_PUBLIC_ID mismatch against the measured cmdline.
restore_sealed_node_env_from_raw_vault() {
  local env_file="${1:-${NODE_ENV_PATH:-$NODE_ENV_FILE}}"
  local expected_node_id="${2:-}"
  local cmdline_path="${3:-${UKI_CMDLINE_FILE:-${NODE_CMDLINE_PATH:-/proc/cmdline}}}"

  if [[ -L "$env_file" ]]; then
    echo "elektrine-node-bootstrap: ERROR refusing symlink node env destination at ${env_file}" >&2
    return 1
  fi

  local raw_vault_dev=""
  if ! raw_vault_dev="$(_resolve_node_raw_vault_dev)"; then
    return 1
  fi

  local sev_dev="${NODE_SEV_GUEST_DEV:-/dev/sev-guest}"
  if [[ ! -c "$sev_dev" && "${NODE_ENV_SEAL_ALLOW_FILE_VAULT:-0}" != "1" ]]; then
    return 1
  fi

  local seal_bin=""
  seal_bin="$(_uki_seal_bin 2>/dev/null || true)"
  if [[ -z "$seal_bin" || ! -x "$seal_bin" ]]; then
    return 1
  fi

  local min_seq="${UKI_SECRETS_MIN_SEQ:-}"
  if [[ -z "$min_seq" && -r "$cmdline_path" ]]; then
    local tok=""
    local -a cmd_tokens=()
    IFS=' ' read -r -a cmd_tokens < "$cmdline_path" || true
    for tok in "${cmd_tokens[@]}"; do
      case "$tok" in
        elektrine.secrets_min_seq=*)
          local v="${tok#elektrine.secrets_min_seq=}"
          if [[ "$v" =~ ^[0-9]+$ && "$v" -gt 0 ]]; then
            min_seq="$v"
          fi
          ;;
      esac
    done
  fi

  local stage_dir=""
  stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-node-env-unseal.XXXXXX")"
  chmod 0700 "$stage_dir"
  local seq_file="${NODE_SECRETS_SEQ_FILE:-${NODE_RUN_DIR}/secrets.seq}"
  mkdir -p "$(dirname "$seq_file")"
  local -a unseal_args=(raw-unseal --device "$raw_vault_dev" --domain secrets --dest-dir "$stage_dir" --seq-file "$seq_file")
  if [[ -n "$min_seq" && "$min_seq" =~ ^[0-9]+$ && "$min_seq" -gt 0 ]]; then
    unseal_args+=(--min-seq "$min_seq")
  fi

  if ! "$seal_bin" "${unseal_args[@]}" >/dev/null 2>&1; then
    rm -rf "$stage_dir" || true
    return 1
  fi

  local sealed_src=""
  if [[ -f "${stage_dir}/run/elektrine/node.env" && ! -L "${stage_dir}/run/elektrine/node.env" ]]; then
    sealed_src="${stage_dir}/run/elektrine/node.env"
  elif [[ -f "${stage_dir}/etc/elektrine-node/node.env" && ! -L "${stage_dir}/etc/elektrine-node/node.env" ]]; then
    sealed_src="${stage_dir}/etc/elektrine-node/node.env"
  else
    rm -rf "$stage_dir" || true
    return 1
  fi

  if ! "$seal_bin" node-verify-env --input "$sealed_src" >/dev/null 2>&1; then
    echo "elektrine-node-bootstrap: ERROR unsealed node.env failed uki-seal node-verify-env" >&2
    rm -rf "$stage_dir" || true
    return 1
  fi

  if [[ -n "$expected_node_id" ]]; then
    local unsealed_id=""
    unsealed_id="$(awk -F= '$1=="NODE_PUBLIC_ID"{print $2; exit}' "$sealed_src" 2>/dev/null | tr -d "\"'\r\n[:space:]" || true)"
    if [[ "$unsealed_id" != "$expected_node_id" ]]; then
      echo "elektrine-node-bootstrap: ERROR unsealed node.env NODE_PUBLIC_ID (${unsealed_id:-empty}) does not match cmdline (${expected_node_id})" >&2
      rm -rf "$stage_dir" || true
      return 1
    fi
  fi

  mkdir -p "$(dirname "$env_file")"
  local tmp_env=""
  tmp_env="$(mktemp "$(dirname "$env_file")/.tmp.XXXXXX")"
  chmod 0600 "$tmp_env"
  cp "$sealed_src" "$tmp_env"
  chmod 0600 "$tmp_env"
  mv -f "$tmp_env" "$env_file"
  if [[ -f "${sealed_src}.sig" && ! -L "${sealed_src}.sig" && ! -L "${env_file}.sig" ]]; then
    local tmp_sig=""
    tmp_sig="$(mktemp "$(dirname "$env_file")/.tmp.sig.XXXXXX")"
    chmod 0600 "$tmp_sig"
    cp "${sealed_src}.sig" "$tmp_sig"
    chmod 0600 "$tmp_sig"
    mv -f "$tmp_sig" "${env_file}.sig"
  fi
  rm -rf "$stage_dir" || true
  echo "elektrine-node-bootstrap: restored verified sealed ${env_file} from ELKRAW01 secrets slot on ${raw_vault_dev}"
  return 0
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

  # Compiled-Rust pre-parse gate: rejects symlinks, oversized files, NUL bytes,
  # shell metacharacters, unknown keys, untrusted URLs, invalid roles, and
  # constant-time role_mask_digest mismatches before root bash reads a line.
  local seal_bin=""
  if seal_bin="$(_uki_seal_bin 2>/dev/null)"; then
    if ! "$seal_bin" node-verify-env --input "$env_file" >/dev/null; then
      echo "elektrine-node-bootstrap: ERROR uki-seal node-verify-env rejected ${env_file}" >&2
      return 1
    fi
  elif [[ -f /etc/elektrine-uki-native ]]; then
    echo "elektrine-node-bootstrap: ERROR uki-seal binary missing on sealed UKI" >&2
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
  NODE_ISOLATION_LEVEL=""
  NODE_CONTROL_PLANE_ADMIN_MODE=""
  NODE_CUSTOM_DOMAIN=""
  NODE_IPV6=""
  NODE_IPV6_PREFIX=""
  NODE_PUBLIC_IFACE=""
  NODE_TLS_CERT_SHA256=""
  NODE_TLS_SPKI_SHA256=""
  NODE_HEARTBEAT_INTERVAL_SECS="60"
  NODE_KT_WITNESS_PUBLIC_KEY=""
  NODE_MONARCH_R255_PUBKEY_HEX=""
  NODE_WG_PUBLIC_KEY=""
  NODE_ONION_ADDRESS=""
  EDGE_SITE_TOKEN=""
  EDGE_SITE_HMAC_SECRET=""
  EDGE_CADDY_CACHE_WRAP_KEY=""
  EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=""
  EDGE_OHTTP_GATEWAY_URL=""
  MAID_SERVER_ID=""
  MAID_FLEET_REGISTRATION_KEY=""
  KT_WITNESS_LOG_ORIGIN=""
  KT_WITNESS_LOG_PUBKEY=""
  KT_WITNESS_LOGS=""
  KT_WITNESS_MIN_TREE_SIZE=""
  KT_WITNESS_REQUIRE_EXISTING_STATE=""
  KT_WITNESS_PEER_FLOOR_URLS=""
  KT_WITNESS_PEER_PUBKEYS=""
  KT_WITNESS_REQUIRE_PEER_FLOOR=""
  NODE_APP_RETENTION=""
  NODE_APPS_STATE_WRAP_KEY=""
  ELEKTRINE_STATE_SEAL_KEY_HEX=""
  NODE_THEME_JSON=""
  NODE_THEME_B64=""
  ARBLARG_DOMAIN=""
  ARBLARG_RETENTION_HOURS=""
  ARBLARG_PERSISTENT_IDENTITY=""
  ARBLARG_VOICE_RELAY=""
  ARBLARG_BLOCKED_DOMAINS=""
  SOCIAL_PDS_DOMAIN=""
  SOCIAL_PDS_HANDLE=""
  SOCIAL_PDS_HANDLE_DOMAIN=""
  SOCIAL_PDS_PROFILE_URL=""
  SOCIAL_PDS_CHAR_LIMIT=""
  SOCIAL_PDS_BLOCKED_DOMAINS=""
  AP_RELAY_TOKEN=""
  MAIL_BRIDGE_BIND_MODE=""
  MAIL_BRIDGE_LEASE_URL=""
  MAIL_BRIDGE_WG_IP=""

  local dq_re='^"(.*)"$'
  local sq_re="^'(.*)'$"
  local kt_logs_re='^[A-Za-z0-9._/-]+\|[A-Za-z0-9+/=]+(;[A-Za-z0-9._/-]+\|[A-Za-z0-9+/=]+)*$'
  local kt_min_tree_re='^([0-9]+|[A-Za-z0-9._/-]+=[0-9]+(;[A-Za-z0-9._/-]+=[0-9]+)*)$'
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

    if [[ "$key" == "KT_WITNESS_LOGS" || "$key" == "KT_WITNESS_PEER_PUBKEYS" ]]; then
      if [[ -n "$val" && ! "$val" =~ $kt_logs_re ]]; then
        echo "elektrine-node-bootstrap: ERROR invalid ${key} format" >&2
        return 1
      fi
      if [[ "$key" == "KT_WITNESS_LOGS" ]]; then
        KT_WITNESS_LOGS="$val"
      else
        KT_WITNESS_PEER_PUBKEYS="$val"
      fi
      continue
    fi

    if [[ "$key" == "KT_WITNESS_MIN_TREE_SIZE" ]]; then
      if [[ -n "$val" && ! "$val" =~ $kt_min_tree_re ]]; then
        echo "elektrine-node-bootstrap: ERROR invalid KT_WITNESS_MIN_TREE_SIZE format" >&2
        return 1
      fi
      KT_WITNESS_MIN_TREE_SIZE="$val"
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
      NODE_ISOLATION_LEVEL) NODE_ISOLATION_LEVEL="$val" ;;
      NODE_CONTROL_PLANE_ADMIN_MODE) NODE_CONTROL_PLANE_ADMIN_MODE="$val" ;;
      NODE_CUSTOM_DOMAIN) NODE_CUSTOM_DOMAIN="$val" ;;
      NODE_IPV6) NODE_IPV6="$val" ;;
      NODE_IPV6_PREFIX) NODE_IPV6_PREFIX="$val" ;;
      NODE_PUBLIC_IFACE) NODE_PUBLIC_IFACE="$val" ;;
      NODE_HEARTBEAT_INTERVAL_SECS) NODE_HEARTBEAT_INTERVAL_SECS="$val" ;;
      NODE_KT_WITNESS_PUBLIC_KEY) NODE_KT_WITNESS_PUBLIC_KEY="$val" ;;
      NODE_MONARCH_R255_PUBKEY_HEX) NODE_MONARCH_R255_PUBKEY_HEX="$val" ;;
      NODE_WG_PUBLIC_KEY) NODE_WG_PUBLIC_KEY="$val" ;;
      NODE_ONION_ADDRESS) NODE_ONION_ADDRESS="$val" ;;
      EDGE_SITE_TOKEN) EDGE_SITE_TOKEN="$val" ;;
      EDGE_SITE_HMAC_SECRET) EDGE_SITE_HMAC_SECRET="$val" ;;
      EDGE_CADDY_CACHE_WRAP_KEY) EDGE_CADDY_CACHE_WRAP_KEY="$val" ;;
      # Accepted for backward compatibility with older bootstrap payloads,
      # but intentionally ignored: the origin Ed25519 pubkey is pinned
      # inside the measured systemd units and must never be overridden.
      EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX) : ;;
      EDGE_OHTTP_GATEWAY_URL) EDGE_OHTTP_GATEWAY_URL="$val" ;;
      MAID_SERVER_ID) MAID_SERVER_ID="$val" ;;
      MAID_FLEET_REGISTRATION_KEY) MAID_FLEET_REGISTRATION_KEY="$val" ;;
      KT_WITNESS_LOG_ORIGIN) KT_WITNESS_LOG_ORIGIN="$val" ;;
      KT_WITNESS_LOG_PUBKEY) KT_WITNESS_LOG_PUBKEY="$val" ;;
      KT_WITNESS_REQUIRE_EXISTING_STATE) KT_WITNESS_REQUIRE_EXISTING_STATE="$val" ;;
      KT_WITNESS_PEER_FLOOR_URLS) KT_WITNESS_PEER_FLOOR_URLS="$val" ;;
      KT_WITNESS_REQUIRE_PEER_FLOOR) KT_WITNESS_REQUIRE_PEER_FLOOR="$val" ;;
      NODE_APP_RETENTION) NODE_APP_RETENTION="$val" ;;
      NODE_APPS_STATE_WRAP_KEY) NODE_APPS_STATE_WRAP_KEY="$val" ;;
      ELEKTRINE_STATE_SEAL_KEY_HEX) ELEKTRINE_STATE_SEAL_KEY_HEX="$val" ;;
      NODE_THEME_JSON) NODE_THEME_JSON="$val" ;;
      NODE_THEME_B64) NODE_THEME_B64="$val" ;;
      ARBLARG_DOMAIN) ARBLARG_DOMAIN="$val" ;;
      ARBLARG_RETENTION_HOURS) ARBLARG_RETENTION_HOURS="$val" ;;
      ARBLARG_PERSISTENT_IDENTITY) ARBLARG_PERSISTENT_IDENTITY="$val" ;;
      ARBLARG_VOICE_RELAY) ARBLARG_VOICE_RELAY="$val" ;;
      ARBLARG_BLOCKED_DOMAINS) ARBLARG_BLOCKED_DOMAINS="$val" ;;
      SOCIAL_PDS_DOMAIN) SOCIAL_PDS_DOMAIN="$val" ;;
      SOCIAL_PDS_HANDLE) SOCIAL_PDS_HANDLE="$val" ;;
      SOCIAL_PDS_HANDLE_DOMAIN) SOCIAL_PDS_HANDLE_DOMAIN="$val" ;;
      SOCIAL_PDS_PROFILE_URL) SOCIAL_PDS_PROFILE_URL="$val" ;;
      SOCIAL_PDS_CHAR_LIMIT) SOCIAL_PDS_CHAR_LIMIT="$val" ;;
      SOCIAL_PDS_BLOCKED_DOMAINS) SOCIAL_PDS_BLOCKED_DOMAINS="$val" ;;
      AP_RELAY_TOKEN) AP_RELAY_TOKEN="$val" ;;
      MAIL_BRIDGE_BIND_MODE) MAIL_BRIDGE_BIND_MODE="$val" ;;
      MAIL_BRIDGE_LEASE_URL) MAIL_BRIDGE_LEASE_URL="$val" ;;
      MAIL_BRIDGE_WG_IP) MAIL_BRIDGE_WG_IP="$val" ;;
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

  if [[ -n "$NODE_CONTROL_PLANE_HOST" ]]; then
    if [[ ! "$NODE_CONTROL_PLANE_HOST" =~ ^(api\.|origin\.)?elektrine\.com(:[0-9]{1,5})?$ ]]; then
      echo "elektrine-node-bootstrap: ERROR untrusted NODE_CONTROL_PLANE_HOST: ${NODE_CONTROL_PLANE_HOST}" >&2
      return 1
    fi
  fi

  if [[ -n "$NODE_CUSTOM_DOMAIN" ]]; then
    NODE_CUSTOM_DOMAIN="$(_normalize_hostname "$NODE_CUSTOM_DOMAIN")"
    if [[ ! "$NODE_CUSTOM_DOMAIN" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]; then
      echo "elektrine-node-bootstrap: ERROR invalid NODE_CUSTOM_DOMAIN: ${NODE_CUSTOM_DOMAIN}" >&2
      return 1
    fi
  fi

  if [[ -n "$NODE_IPV6" ]]; then
    NODE_IPV6="$(_trim_lower "$NODE_IPV6")"
    if [[ ! "$NODE_IPV6" =~ ^[23][0-9a-f]{3}:[0-9a-f:]+$ || "$NODE_IPV6" == */* ]]; then
      echo "elektrine-node-bootstrap: ERROR invalid NODE_IPV6: ${NODE_IPV6}" >&2
      return 1
    fi
  fi

  if [[ -n "$NODE_IPV6_PREFIX" ]]; then
    NODE_IPV6_PREFIX="$(_trim_lower "$NODE_IPV6_PREFIX")"
    if [[ ! "$NODE_IPV6_PREFIX" =~ ^[23][0-9a-f]{3}:[0-9a-f:]+/([4-9][0-9]|1[01][0-9]|12[0-8])$ ]]; then
      echo "elektrine-node-bootstrap: ERROR invalid NODE_IPV6_PREFIX: ${NODE_IPV6_PREFIX}" >&2
      return 1
    fi
    local v6_plen="${NODE_IPV6_PREFIX#*/}"
    if (( v6_plen < 48 || v6_plen > 128 )); then
      echo "elektrine-node-bootstrap: ERROR invalid NODE_IPV6_PREFIX length: ${NODE_IPV6_PREFIX}" >&2
      return 1
    fi
  fi

  if [[ -n "$ARBLARG_DOMAIN" ]]; then
    ARBLARG_DOMAIN="$(_normalize_hostname "$ARBLARG_DOMAIN")"
    if [[ ! "$ARBLARG_DOMAIN" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]; then
      echo "elektrine-node-bootstrap: ERROR invalid ARBLARG_DOMAIN: ${ARBLARG_DOMAIN}" >&2
      return 1
    fi
  fi

  if [[ -n "$SOCIAL_PDS_DOMAIN" ]]; then
    SOCIAL_PDS_DOMAIN="$(_normalize_hostname "$SOCIAL_PDS_DOMAIN")"
    if [[ ! "$SOCIAL_PDS_DOMAIN" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]]; then
      echo "elektrine-node-bootstrap: ERROR invalid SOCIAL_PDS_DOMAIN: ${SOCIAL_PDS_DOMAIN}" >&2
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

  if [[ -n "$MAIL_BRIDGE_LEASE_URL" ]] && ! is_allowed_api_url "$MAIL_BRIDGE_LEASE_URL"; then
    echo "elektrine-node-bootstrap: ERROR untrusted MAIL_BRIDGE_LEASE_URL: ${MAIL_BRIDGE_LEASE_URL}" >&2
    return 1
  fi

  if [[ -n "$MAIL_BRIDGE_WG_IP" ]]; then
    if [[ ! "$MAIL_BRIDGE_WG_IP" =~ ^(10\.([0-9]{1,3}\.){2}[0-9]{1,3}|100\.(6[4-9]|[7-9][0-9]|1[0-1][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[0-1])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|127\.0\.0\.1)$ ]]; then
      echo "elektrine-node-bootstrap: ERROR invalid non-private MAIL_BRIDGE_WG_IP: ${MAIL_BRIDGE_WG_IP}" >&2
      return 1
    fi
  fi

  if [[ -n "$KT_WITNESS_REQUIRE_EXISTING_STATE" ]]; then
    case "$KT_WITNESS_REQUIRE_EXISTING_STATE" in
      1|0|true|false|on|off) ;;
      *)
        echo "elektrine-node-bootstrap: ERROR invalid KT_WITNESS_REQUIRE_EXISTING_STATE: ${KT_WITNESS_REQUIRE_EXISTING_STATE}" >&2
        return 1
        ;;
    esac
  fi

  if [[ -n "$KT_WITNESS_REQUIRE_PEER_FLOOR" ]]; then
    case "$KT_WITNESS_REQUIRE_PEER_FLOOR" in
      1|0|true|false|on|off) ;;
      *)
        echo "elektrine-node-bootstrap: ERROR invalid KT_WITNESS_REQUIRE_PEER_FLOOR: ${KT_WITNESS_REQUIRE_PEER_FLOOR}" >&2
        return 1
        ;;
    esac
  fi

  if [[ -n "$KT_WITNESS_PEER_FLOOR_URLS" ]]; then
    local peer_url=""
    local -a peer_urls=()
    IFS=',' read -ra peer_urls <<<"$KT_WITNESS_PEER_FLOOR_URLS"
    if [[ "${#peer_urls[@]}" -eq 0 ]]; then
      echo "elektrine-node-bootstrap: ERROR empty KT_WITNESS_PEER_FLOOR_URLS" >&2
      return 1
    fi
    for peer_url in "${peer_urls[@]}"; do
      if ! is_allowed_api_url "$peer_url"; then
        echo "elektrine-node-bootstrap: ERROR untrusted KT_WITNESS_PEER_FLOOR_URLS entry: ${peer_url}" >&2
        return 1
      fi
    done
  fi

  if [[ -n "$KT_WITNESS_PEER_PUBKEYS" ]]; then
    local peer_pk=""
    local -a peer_pks=()
    IFS=';' read -ra peer_pks <<<"$KT_WITNESS_PEER_PUBKEYS"
    for peer_pk in "${peer_pks[@]}"; do
      if [[ ! "$peer_pk" =~ ^[A-Za-z0-9._/-]{1,128}\|[A-Za-z0-9+/=]{40,64}$ ]]; then
        echo "elektrine-node-bootstrap: ERROR invalid KT_WITNESS_PEER_PUBKEYS entry" >&2
        return 1
      fi
    done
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

  if [[ "${NODE_ISOLATION_LEVEL:-}" == "hardware_isolated" && "${NODE_CONTROL_PLANE_ADMIN_MODE:-}" == "enabled" ]]; then
    if role_enabled "$NODE_ROLES" "arblarg_node" || role_enabled "$NODE_ROLES" "social_pds"; then
      echo "elektrine-node-bootstrap: ERROR NODE_ISOLATION_LEVEL=hardware_isolated conflicts with NODE_CONTROL_PLANE_ADMIN_MODE=enabled" >&2
      return 1
    fi
  fi

  local computed_v1="" computed_v2=""
  computed_v1="$(compute_role_mask_digest "$NODE_ROLES" "$NODE_RSPAMD_ENABLED")" || return 1
  computed_v2="$(compute_role_mask_digest "$NODE_ROLES" "$NODE_RSPAMD_ENABLED" "${NODE_ISOLATION_LEVEL:-}" "${NODE_CONTROL_PLANE_ADMIN_MODE:-}")" || return 1
  NODE_COMPUTED_ROLE_MASK_DIGEST="$computed_v1"

  if [[ -n "$NODE_ROLE_MASK_DIGEST" ]]; then
    local expected_lower
    expected_lower="$(_trim_lower "$NODE_ROLE_MASK_DIGEST")"
    if [[ "$expected_lower" != "$computed_v2" && "$expected_lower" != "$computed_v1" ]]; then
      echo "elektrine-node-bootstrap: ERROR role_mask_digest mismatch (expected=${expected_lower}, computed=${computed_v2})" >&2
      return 1
    fi
    NODE_COMPUTED_ROLE_MASK_DIGEST="$expected_lower"
  elif [[ -f /etc/elektrine-uki-native ]]; then
    echo "elektrine-node-bootstrap: ERROR missing required NODE_ROLE_MASK_DIGEST on sealed UKI" >&2
    return 1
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
  local extra_san_host=""
  for extra_san_host in "${NODE_CUSTOM_DOMAIN:-}" "${ARBLARG_DOMAIN:-}" "${SOCIAL_PDS_DOMAIN:-}"; do
    if [[ -n "$extra_san_host" && ",${san}," != *",DNS:${extra_san_host},"* ]]; then
      san="${san},DNS:${extra_san_host}"
    fi
  done
  local tmp_cert="" tmp_key=""
  umask 077
  tmp_cert="$(mktemp "${tls_dir}/.fullchain.tmp.XXXXXX")"
  tmp_key="$(mktemp "${tls_dir}/.privkey.tmp.XXXXXX")"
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
  local has_mta=0 has_kt=0 has_monarch=0 has_edge=0
  role_enabled "$NODE_ROLES" "mta_relay" && has_mta=1
  role_enabled "$NODE_ROLES" "kt_witness" && has_kt=1
  role_enabled "$NODE_ROLES" "monarch_oracle" && has_monarch=1
  role_enabled "$NODE_ROLES" "edge_proxy" && has_edge=1
  if [[ "$has_mta" -eq 0 && "$has_kt" -eq 0 && "$has_monarch" -eq 0 && "$has_edge" -eq 0 && "$(normalize_bool "${COOP_EDGE:-false}")" != "true" ]]; then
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

  if [[ "$has_mta" -eq 1 ]]; then
    local mx_tls_dir="${NODE_MX_TLS_DIR:-$(dirname "${NODE_TLS_DIR:-${NODE_RUN_DIR}/tls}")/mx-tls}"
    local mx_cert="${mx_tls_dir}/fullchain.pem"
    local mx_key="${mx_tls_dir}/privkey.pem"
    local mx_is_acme=0
    if [[ -s "$mx_cert" ]] && command -v openssl >/dev/null 2>&1; then
      local mx_sub mx_iss
      mx_sub="$(openssl x509 -noout -subject -in "$mx_cert" 2>/dev/null | sed 's/^subject=//')"
      mx_iss="$(openssl x509 -noout -issuer -in "$mx_cert" 2>/dev/null | sed 's/^issuer=//')"
      if [[ -n "$mx_sub" && -n "$mx_iss" && "$mx_sub" != "$mx_iss" ]]; then
        mx_is_acme=1
      fi
    fi
    if [[ "$mx_is_acme" -eq 0 ]]; then
      mkdir -p "$mx_tls_dir"
      chmod 0750 "$mx_tls_dir"
      chown 0:10001 "$mx_tls_dir" 2>/dev/null || true
      install -m 0640 -o 0 -g 10001 "$cert_path" "$mx_cert" 2>/dev/null || cp -f "$cert_path" "$mx_cert"
      install -m 0640 -o 0 -g 10001 "$key_path" "$mx_key" 2>/dev/null || cp -f "$key_path" "$mx_key"
    fi
  fi

  if command -v systemctl >/dev/null 2>&1; then
    if [[ "$has_mta" -eq 1 || "$has_kt" -eq 1 || "$has_monarch" -eq 1 ]]; then
      systemctl restart --no-block elektrine-node-control-tls.service 2>/dev/null || true
    fi
    if [[ "$has_mta" -eq 1 ]]; then
      systemctl restart --no-block elektrine-mta-inbound.service 2>/dev/null || true
    fi
  fi

  if [[ "${NODE_TLS_SKIP_REATTEST:-0}" != "1" ]]; then
    collect_live_role_keys
    post_node_attestation
  fi
}

_stage_node_app_sev_snp_report() {
  local binding="$1"
  local out_path="$2"
  local sev_dev="${NODE_SEV_GUEST_DEV:-/dev/sev-guest}"
  if [[ -L "$out_path" ]]; then
    echo "elektrine-node-bootstrap: ERROR refusing symlink SEV-SNP report path ${out_path}" >&2
    return 1
  fi
  if [[ ! -c "$sev_dev" && "${NODE_APP_REPORT_ALLOW_MOCK:-0}" != "1" ]]; then
    return 0
  fi
  local seal_bin=""
  seal_bin="$(_uki_seal_bin 2>/dev/null || true)"
  if [[ -z "$seal_bin" || ! -x "$seal_bin" ]]; then
    return 0
  fi
  mkdir -p "$(dirname "$out_path")"
  if "$seal_bin" node-app-report "$binding" "$out_path" >/dev/null 2>&1 && [[ -f "$out_path" && ! -L "$out_path" ]]; then
    chmod 0444 "$out_path" 2>/dev/null || true
    chown 0:10001 "$out_path" 2>/dev/null || true
  fi
  return 0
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
  if [[ "$has_mta" -eq 1 || "$has_kt" -eq 1 || "$has_monarch" -eq 1 || "$has_edge" -eq 1 || "$(normalize_bool "${COOP_EDGE:-false}")" == "true" ]]; then
    ensure_ephemeral_node_tls_cert
    local tls_dir="${NODE_TLS_DIR:-${NODE_RUN_DIR}/tls}"
    tls_cert="${tls_dir}/fullchain.pem"
    tls_key="${tls_dir}/privkey.pem"
    if [[ -s "$tls_cert" ]]; then
      NODE_TLS_CERT_SHA256="$(_cert_sha256_hex "$tls_cert" || true)"
      NODE_TLS_SPKI_SHA256="$(_cert_spki_sha256_hex "$tls_cert" || true)"
    fi
  fi

  if [[ "$has_mta" -eq 1 ]]; then
    local mx_tls_dir="${NODE_MX_TLS_DIR:-$(dirname "${NODE_TLS_DIR:-${NODE_RUN_DIR}/tls}")/mx-tls}"
    local mx_tls_cert="${mx_tls_dir}/fullchain.pem"
    local mx_tls_key="${mx_tls_dir}/privkey.pem"
    mkdir -p "$mx_tls_dir"
    chmod 0750 "$mx_tls_dir"
    chown 0:10001 "$mx_tls_dir" 2>/dev/null || true
    if [[ ! -s "$mx_tls_cert" || ! -s "$mx_tls_key" ]]; then
      install -m 0640 -o 0 -g 10001 "$tls_cert" "$mx_tls_cert" 2>/dev/null || cp -f "$tls_cert" "$mx_tls_cert"
      install -m 0640 -o 0 -g 10001 "$tls_key" "$mx_tls_key" 2>/dev/null || cp -f "$tls_key" "$mx_tls_key"
    fi
    local mta_env="${NODE_ROLE_ENV_DIR}/mta.env"
    local mta_role_key mta_webhook_key mta_state_seal_key=""
    mta_role_key="$(_derive_role_token "$NODE_API_KEY" "mta_relay")"
    mta_webhook_key="${NODE_WEBHOOK_SECRET:-$(_derive_role_token "$NODE_API_KEY" "mta_webhook")}"
    if [[ "${ELEKTRINE_STATE_SEAL_KEY_HEX:-}" =~ ^[0-9a-fA-F]{64}$ ]]; then
      mta_state_seal_key="$(printf '%s' "$ELEKTRINE_STATE_SEAL_KEY_HEX" | tr 'A-F' 'a-f')"
    elif [[ -r "$mta_env" && ! -L "$mta_env" ]]; then
      local existing_seal_key=""
      existing_seal_key="$(awk -F= '$1=="ELEKTRINE_STATE_SEAL_KEY_HEX"{print $2; exit}' "$mta_env" 2>/dev/null | tr -d '[:space:]' || true)"
      if [[ "$existing_seal_key" =~ ^[0-9a-fA-F]{64}$ ]]; then
        mta_state_seal_key="$(printf '%s' "$existing_seal_key" | tr 'A-F' 'a-f')"
      fi
    fi
    if [[ -z "$mta_state_seal_key" ]]; then
      if command -v openssl >/dev/null 2>&1; then
        mta_state_seal_key="$(openssl rand -hex 32 2>/dev/null | tr 'A-F' 'a-f' || true)"
      fi
      if [[ ! "$mta_state_seal_key" =~ ^[0-9a-f]{64}$ ]]; then
        mta_state_seal_key="$(od -An -tx1 -N32 /dev/urandom 2>/dev/null | tr -d ' \n\r\t' | tr 'A-F' 'a-f' || true)"
      fi
    fi
    # Keep dedicated mta_relay webhooks on ELEKTRINE_API_BASE_URL (https://elektrine.com)
    # because origin.elektrine.com drops direct port 443 from non-edge IPs under
    # EDGE_ORIGIN_LOCKDOWN=true, whereas the edge POPs proxy /api/mta/* with HMAC auth.
    local mta_api_base="${ELEKTRINE_API_BASE_URL%/}"
    local mta_signcsr_line=""
    if [[ -n "${NODE_PUBLIC_ID:-}" ]]; then
      mta_signcsr_line="
ELEKTRINE_MX_TLS_SIGNCSR_URL=${mta_api_base}/api/compute/${NODE_PUBLIC_ID}/mx-tls/signcsr"
    fi
    local mta_body
    mta_body="PHOENIX_BASE_URL=${mta_api_base}
MTA_WEBHOOK_URL=${mta_api_base}/api/mta/inbound
PHOENIX_API_KEY=${mta_webhook_key}
MTA_INBOUND_API_KEY=${mta_role_key}
MTA_OUTBOUND_API_KEY=${mta_role_key}
ELEKTRINE_MX_HOSTNAME=${NODE_HOSTNAME}
ELEKTRINE_MX_ROLE=dedicated
ELEKTRINE_PRIMARY_DOMAIN=${NODE_CUSTOM_DOMAIN:-$NODE_HOSTNAME}
ELEKTRINE_PRIMARY_DOMAINS=${NODE_CUSTOM_DOMAIN:-$NODE_HOSTNAME}
ELEKTRINE_FILTER_MODE=builtin
ELEKTRINE_MX_ENCLAVE_TLS=1
ELEKTRINE_STATE_SEAL_KEY_HEX=${mta_state_seal_key}${mta_signcsr_line}
ELEKTRINE_TLS_CERT=${mx_tls_cert}
ELEKTRINE_TLS_KEY=${mx_tls_key}"
    _write_atomic "$mta_env" 0600 "$mta_body"
  fi

  local node_acme_email="acme@elektrine.com"
  if [[ -n "${NODE_PUBLIC_ID:-}" && "${NODE_PUBLIC_ID}" =~ ^[A-Za-z0-9._-]+$ ]]; then
    node_acme_email="acme-${NODE_PUBLIC_ID}@elektrine.com"
  fi
  local use_edge_ech_caddy=0
  if [[ "$has_edge" -eq 1 && -n "${EDGE_SITE_TOKEN:-}" && -n "${NODE_HOSTNAME:-}" ]]; then
    use_edge_ech_caddy=1
  fi

  if role_enabled "$NODE_ROLES" "edge_proxy" || role_enabled "$NODE_ROLES" "ohttp_relay"; then
    local edge_env="${NODE_ROLE_ENV_DIR}/edge.env"
    local edge_ohttp_gw="${EDGE_OHTTP_GATEWAY_URL:-https://${NODE_CONTROL_PLANE_HOST:-elektrine.com}/api/ohttp}"
    local edge_token="${EDGE_SITE_TOKEN:-$(_derive_role_token "$NODE_API_KEY" "edge_proxy")}"
    local extra_tls_domains="" seen_extra_tls="," extra_host=""
    for extra_host in "${NODE_HOSTNAME:-}" "${NODE_CUSTOM_DOMAIN:-}" "${ARBLARG_DOMAIN:-}" "${SOCIAL_PDS_DOMAIN:-}"; do
      if [[ -n "$extra_host" && "$seen_extra_tls" != *",${extra_host},"* ]]; then
        seen_extra_tls="${seen_extra_tls}${extra_host},"
        if [[ -n "$extra_tls_domains" ]]; then
          extra_tls_domains="${extra_tls_domains},${extra_host}"
        else
          extra_tls_domains="${extra_host}"
        fi
      fi
    done
    local edge_body
    edge_body="EDGE_SITE_NAME=${NODE_HOSTNAME}
EDGE_CONTROL_PLANE_URL=${ELEKTRINE_API_BASE_URL%/}
EDGE_SITE_TOKEN=${edge_token}
EDGE_OHTTP_GATEWAY_URL=${edge_ohttp_gw}
EDGE_EXTRA_TLS_DOMAINS=${extra_tls_domains}
EDGE_PRODUCTION=1"
    if [[ -n "${EDGE_SITE_HMAC_SECRET:-}" ]]; then
      edge_body="${edge_body}
EDGE_SITE_HMAC_SECRET=${EDGE_SITE_HMAC_SECRET}"
    fi
    # EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX is pinned inside elektrine-edge.service
    # and must never be overridden via EnvironmentFile=.
    _write_atomic "$edge_env" 0600 "$edge_body"
    chown 0:0 "$edge_env" 2>/dev/null || true

    # Least-privilege ACME-only env file for caddy.service (excludes HMAC/MASQUE secrets).
    # Preserve the existing inode on bootstrap retry (no rename(2) over an already
    # InaccessiblePaths-masked file, which would lazily detach bind mounts in running units).
    local caddy_acme_env="${NODE_CADDY_ACME_ENV:-$(dirname "$NODE_ROLE_ENV_DIR")/caddy-acme.env}"
    local caddy_acme_body
    caddy_acme_body="EDGE_CONTROL_PLANE_URL=${ELEKTRINE_API_BASE_URL%/}
EDGE_SITE_TOKEN=${edge_token}
EDGE_ACME_EMAIL=${node_acme_email}"
    if [[ "$use_edge_ech_caddy" -eq 1 ]]; then
      local ech_public_name="${EDGE_ECH_PUBLIC_NAME:-${NODE_HOSTNAME}}"
      caddy_acme_body="${caddy_acme_body}
EDGE_ECH_PUBLIC_NAME=${ech_public_name}
NODE_CADDY_CONFIG=/etc/caddy/Caddyfile.edge"
    elif [[ -n "${EDGE_ECH_PUBLIC_NAME:-}" ]]; then
      caddy_acme_body="${caddy_acme_body}
EDGE_ECH_PUBLIC_NAME=${EDGE_ECH_PUBLIC_NAME}"
    fi
    if [[ -L "$caddy_acme_env" ]]; then
      echo "elektrine-node-bootstrap: ERROR refusing symlink ${caddy_acme_env}" >&2
      return 1
    elif [[ -f "$caddy_acme_env" ]]; then
      chmod 0600 "$caddy_acme_env"
      chown 0:0 "$caddy_acme_env" 2>/dev/null || true
      printf '%s\n' "$caddy_acme_body" > "$caddy_acme_env"
    else
      _write_atomic "$caddy_acme_env" 0600 "$caddy_acme_body"
      chown 0:0 "$caddy_acme_env" 2>/dev/null || true
    fi

    if [[ -x /usr/local/sbin/elektrine-edge-masque-nft ]]; then
      /usr/local/sbin/elektrine-edge-masque-nft 2>/dev/null || true
    fi
  fi

  if role_enabled "$NODE_ROLES" "maid_exit" || role_enabled "$NODE_ROLES" "maid_entry"; then
    local maid_env="${NODE_ROLE_ENV_DIR}/maid.env"
    local maid_mode="exit"
    if role_enabled "$NODE_ROLES" "maid_entry" && ! role_enabled "$NODE_ROLES" "maid_exit"; then
      maid_mode="entry"
    fi
    local maid_role_key
    maid_role_key="$(_derive_role_token "$NODE_API_KEY" "maid")"
    local maid_body
    maid_body="CONTROL_PLANE_URL=${ELEKTRINE_API_BASE_URL%/}
NODE_NAME=${NODE_HOSTNAME}
ENDPOINT_HOST=${NODE_HOSTNAME}
LISTEN_PORT=51820
MAID_NODE_MODE=${maid_mode}
DNS_FILTERING_RELAY=1
MAID_SEND_PEER_DNS_HEADER=${MAID_SEND_PEER_DNS_HEADER:-1}
API_KEY=${maid_role_key}"
    if [[ -n "${MAID_SERVER_ID:-}" ]]; then
      maid_body="${maid_body}
SERVER_ID=${MAID_SERVER_ID}"
    fi
    if [[ -n "${MAID_FLEET_REGISTRATION_KEY:-}" ]]; then
      maid_body="${maid_body}
MAID_FLEET_REGISTRATION_KEY=${MAID_FLEET_REGISTRATION_KEY}"
    fi
    if role_enabled "$NODE_ROLES" "mail_bridge"; then
      maid_body="${maid_body}
MAID_WG_ALLOW_TCP_PORTS=1025,1143,8080,8081"
    fi
    _write_atomic "$maid_env" 0600 "$maid_body"
  fi

  local resolved_raw_vault_dev="${ELEKTRINE_RAW_VAULT_DEV:-}"
  if [[ -z "$resolved_raw_vault_dev" ]]; then
    local mount_status_file="${NODE_UKI_MOUNT_STATUS_FILE:-/run/elektrine-uki-mount.status}"
    if [[ -r "$mount_status_file" ]]; then
      resolved_raw_vault_dev="$(awk -F= '$1=="raw_vault_dev"{print $2; exit}' "$mount_status_file" 2>/dev/null || true)"
    fi
  fi

  local sev_snp_attested=0
  if [[ -e "${NODE_SEV_GUEST_DEV:-/dev/sev-guest}" ]]; then
    sev_snp_attested=1
  fi

  local cp_admin_disabled=0
  if [[ "${NODE_CONTROL_PLANE_ADMIN_MODE:-}" == "disabled" ]]; then
    cp_admin_disabled=1
  fi

  if role_enabled "$NODE_ROLES" "arblarg_node"; then
    local arblarg_env="${NODE_ROLE_ENV_DIR}/arblarg.env"
    local arblarg_domain="${ARBLARG_DOMAIN:-${NODE_CUSTOM_DOMAIN:-${NODE_HOSTNAME}}}"
    local arblarg_report="${NODE_RUN_DIR}/arblarg-sev-snp.report"
    _stage_node_app_sev_snp_report "elektrine-arblarg-v1:${arblarg_domain}" "$arblarg_report"
    local arblarg_role_key=""
    if [[ "$cp_admin_disabled" -eq 0 ]]; then
      arblarg_role_key="$(_derive_role_token "$NODE_API_KEY" "arblarg_node")"
    fi
    local arblarg_body
    arblarg_body="ARBLARG_DOMAIN=${arblarg_domain}
ARBLARG_ADMIN_TOKEN=${arblarg_role_key}
ARBLARG_RETENTION_HOURS=${ARBLARG_RETENTION_HOURS:-24}
ARBLARG_PERSISTENT_IDENTITY=${ARBLARG_PERSISTENT_IDENTITY:-true}
ARBLARG_VOICE_RELAY=${ARBLARG_VOICE_RELAY:-false}
ARBLARG_BLOCKED_DOMAINS=${ARBLARG_BLOCKED_DOMAINS:-}
NODE_APP_RETENTION=${NODE_APP_RETENTION:-ram}
NODE_RAW_VAULT_DEV=${resolved_raw_vault_dev}
NODE_SEV_SNP_ATTESTED=${sev_snp_attested}
NODE_SEV_SNP_REPORT_FILE=${arblarg_report}
NODE_HOSTNAME=${NODE_HOSTNAME}
NODE_ISOLATION_LEVEL=${NODE_ISOLATION_LEVEL:-}
NODE_CONTROL_PLANE_ADMIN_MODE=${NODE_CONTROL_PLANE_ADMIN_MODE:-}
NODE_THEME_JSON=${NODE_THEME_JSON:-}
NODE_THEME_B64=${NODE_THEME_B64:-}"
    _write_atomic "$arblarg_env" 0600 "$arblarg_body"
    chown 0:0 "$arblarg_env" 2>/dev/null || true
  fi

  if role_enabled "$NODE_ROLES" "social_pds"; then
    local social_env="${NODE_ROLE_ENV_DIR}/social-pds.env"
    local pds_domain="${SOCIAL_PDS_DOMAIN:-${NODE_CUSTOM_DOMAIN:-${NODE_HOSTNAME}}}"
    local pds_report="${NODE_RUN_DIR}/social-pds-sev-snp.report"
    _stage_node_app_sev_snp_report "elektrine-social-pds-v1:${pds_domain}" "$pds_report"
    local social_role_key=""
    if [[ "$cp_admin_disabled" -eq 0 ]]; then
      social_role_key="$(_derive_role_token "$NODE_API_KEY" "social_pds")"
    fi
    local social_body
    social_body="SOCIAL_PDS_DOMAIN=${pds_domain}
SOCIAL_PDS_HANDLE=${SOCIAL_PDS_HANDLE:-me}
SOCIAL_PDS_HANDLE_DOMAIN=${SOCIAL_PDS_HANDLE_DOMAIN:-${NODE_CUSTOM_DOMAIN:-${NODE_HOSTNAME}}}
SOCIAL_PDS_PROFILE_URL=${SOCIAL_PDS_PROFILE_URL:-}
SOCIAL_PDS_CHAR_LIMIT=${SOCIAL_PDS_CHAR_LIMIT:-5000}
SOCIAL_PDS_BLOCKED_DOMAINS=${SOCIAL_PDS_BLOCKED_DOMAINS:-}
SOCIAL_PDS_ADMIN_TOKEN=${social_role_key}
NODE_APP_RETENTION=${NODE_APP_RETENTION:-ram}
NODE_RAW_VAULT_DEV=${resolved_raw_vault_dev}
NODE_SEV_SNP_ATTESTED=${sev_snp_attested}
NODE_SEV_SNP_REPORT_FILE=${pds_report}
NODE_HOSTNAME=${NODE_HOSTNAME}
NODE_ISOLATION_LEVEL=${NODE_ISOLATION_LEVEL:-}
NODE_CONTROL_PLANE_ADMIN_MODE=${NODE_CONTROL_PLANE_ADMIN_MODE:-}
NODE_THEME_JSON=${NODE_THEME_JSON:-}
NODE_THEME_B64=${NODE_THEME_B64:-}"
    _write_atomic "$social_env" 0600 "$social_body"
    chown 0:0 "$social_env" 2>/dev/null || true
  fi

  if role_enabled "$NODE_ROLES" "ap_relay"; then
    local ap_env="${NODE_ROLE_ENV_DIR}/ap-relay.env"
    local ap_report="${NODE_RUN_DIR}/ap-relay-sev-snp.report"
    _stage_node_app_sev_snp_report "elektrine-ap-relay-v1:${NODE_HOSTNAME}" "$ap_report"
    local ap_role_key="${AP_RELAY_TOKEN:-$(_derive_role_token "$NODE_API_KEY" "ap_relay")}"
    local ap_body
    ap_body="AP_RELAY_TOKEN=${ap_role_key}
NODE_SEV_SNP_ATTESTED=${sev_snp_attested}
NODE_SEV_SNP_REPORT_FILE=${ap_report}
NODE_HOSTNAME=${NODE_HOSTNAME}"
    _write_atomic "$ap_env" 0600 "$ap_body"
    chown 0:0 "$ap_env" 2>/dev/null || true
  fi

  if role_enabled "$NODE_ROLES" "mail_bridge"; then
    local bridge_env="${NODE_ROLE_ENV_DIR}/mail-bridge.env"
    local bridge_role_key
    bridge_role_key="$(_derive_role_token "$NODE_API_KEY" "mail_bridge")"
    local wg_iface="${MAIL_BRIDGE_WG_IFACE:-wg0}"
    local wg_ip=""
    if command -v ip >/dev/null 2>&1; then
      wg_ip="$(ip -4 -o addr show dev "$wg_iface" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"
    fi
    if [[ -z "$wg_ip" ]]; then
      if [[ -n "${MAIL_BRIDGE_WG_IP:-}" ]]; then
        wg_ip="${MAIL_BRIDGE_WG_IP}"
      elif role_enabled "$NODE_ROLES" "maid_exit" || role_enabled "$NODE_ROLES" "maid_entry"; then
        wg_ip="10.200.0.1"
      else
        wg_ip="127.0.0.1"
      fi
    fi
    local bridge_body
    bridge_body="ELEKTRINE_API_BASE_URL=${ELEKTRINE_API_BASE_URL%/}
ELEKTRINE_VAULT_PATH=/var/lib/elektrine-node-apps/mail-bridge
ELEKTRINE_UI_BIND=${wg_ip}:8080
ELEKTRINE_IMAP_BIND=${wg_ip}:1143
ELEKTRINE_SMTP_BIND=${wg_ip}:1025
ELEKTRINE_WEBDAV_BIND=${wg_ip}:8081
MAIL_BRIDGE_BIND_MODE=${MAIL_BRIDGE_BIND_MODE:-wireguard_only}
MAIL_BRIDGE_LEASE_URL=${MAIL_BRIDGE_LEASE_URL:-}
NODE_PUBLIC_ID=${NODE_PUBLIC_ID}
NODE_API_KEY=${bridge_role_key}
NODE_HOSTNAME=${NODE_HOSTNAME}"
    _write_atomic "$bridge_env" 0600 "$bridge_body"
    chown 0:0 "$bridge_env" 2>/dev/null || true
  fi

  if role_enabled "$NODE_ROLES" "dns_secondary"; then
    local dns_env="${NODE_ROLE_ENV_DIR}/dns-mirror.env"
    local dns_role_key
    dns_role_key="$(_derive_role_token "$NODE_API_KEY" "dns_secondary")"
    local pub_iface="${NODE_PUBLIC_IFACE:-$(detect_public_iface)}"
    local pub_v4="" pub_v6=""
    if command -v ip >/dev/null 2>&1; then
      pub_v4="$(ip -4 -o addr show dev "$pub_iface" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"
      pub_v6="$(ip -6 -o addr show dev "$pub_iface" scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n 1 || true)"
    fi
    local dns_body
    dns_body="DNS_MIRROR_CONTROL_PLANE_URL=${ELEKTRINE_API_BASE_URL%/}
DNS_MIRROR_NODE_PUBLIC_ID=${NODE_PUBLIC_ID}
DNS_MIRROR_API_KEY=${dns_role_key}
DNS_MIRROR_PRODUCTION=1
DNS_MIRROR_POLL_INTERVAL_SECS=30"
    # DNS_MIRROR_ED25519_PUBKEY_HEX is pinned inside elektrine-dns-mirror.service
    # and must never be overridden via EnvironmentFile=.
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
    _write_atomic "$dns_env" 0600 "$dns_body"
    chown 0:0 "$dns_env" 2>/dev/null || true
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
    if [[ -n "${KT_WITNESS_MIN_TREE_SIZE:-}" ]]; then
      kt_body="${kt_body}
KT_WITNESS_MIN_TREE_SIZE=${KT_WITNESS_MIN_TREE_SIZE}"
    fi
    if [[ -n "${KT_WITNESS_REQUIRE_EXISTING_STATE:-}" ]]; then
      kt_body="${kt_body}
KT_WITNESS_REQUIRE_EXISTING_STATE=${KT_WITNESS_REQUIRE_EXISTING_STATE}"
    fi
    if [[ -n "${KT_WITNESS_PEER_FLOOR_URLS:-}" ]]; then
      kt_body="${kt_body}
KT_WITNESS_PEER_FLOOR_URLS=${KT_WITNESS_PEER_FLOOR_URLS}"
    fi
    if [[ -n "${KT_WITNESS_PEER_PUBKEYS:-}" ]]; then
      kt_body="${kt_body}
KT_WITNESS_PEER_PUBKEYS=${KT_WITNESS_PEER_PUBKEYS}"
    fi
    if [[ -n "${KT_WITNESS_REQUIRE_PEER_FLOOR:-}" ]]; then
      kt_body="${kt_body}
KT_WITNESS_REQUIRE_PEER_FLOOR=${KT_WITNESS_REQUIRE_PEER_FLOOR}"
    fi
    _write_atomic "$kt_env" 0600 "$kt_body"
    chown 0:0 "$kt_env" 2>/dev/null || true
  fi

  if [[ "$has_monarch" -eq 1 ]]; then
    local monarch_env="${NODE_ROLE_ENV_DIR}/monarch.env"
    local monarch_oracle_key monarch_admin_key
    monarch_oracle_key="$(_derive_role_token "$NODE_API_KEY" "monarch_oracle")"
    monarch_admin_key="${NODE_WEBHOOK_SECRET:-$(_derive_role_token "$NODE_API_KEY" "monarch_admin")}"
    local monarch_body
    monarch_body="ELEKTRINE_ORACLE_ONLY=1
ELEKTRINE_MONARCH_EPHEMERAL_R255=1
MONARCH_LISTEN=127.0.0.1:18081
MONARCH_ORACLE_API_KEY=${monarch_oracle_key}
MONARCH_ADMIN_API_KEY=${monarch_admin_key}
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
    local monarch_denied_paths="/metrics /metrics/* /unseal /seal /api/v1/blind/unseal /api/v1/blind/seal /api/v1/blind/retire-previous /api/v1/blind/r255/pss/* /api/v1/frost/unseal /api/v1/frost/seal /api/v1/frost/dkg/* /api/v1/p256/unseal /api/v1/p256/seal /api/v1/p256/pss/* /api/v1/rsa-dkim/unseal /api/v1/rsa-dkim/seal"
    local monarch_allowed_paths="/api/v1/ra/handshake /api/v1/blind/eval /api/v1/blind/eval-r255 /api/v1/blind/burner-encode /api/v1/blind/burner-decode /api/v1/blind/heartbeat /api/v1/frost/keys /api/v1/frost/commit /api/v1/frost/sign /api/v1/p256/keys /api/v1/p256/tweaked-pubkey /api/v1/p256/ecdh-share /api/v1/p256/sign/* /api/v1/p256/presign/* /api/v1/rsa-dkim/keys /api/v1/rsa-dkim/sign-partial"
    local caddy_snippet=""
    if [[ "$has_mta" -eq 1 && "$has_kt" -eq 1 && "$has_monarch" -eq 1 ]]; then
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  @monarch_denied path ${monarch_denied_paths}
  handle @monarch_denied {
    respond 403
  }
  @kt_paths path /add-checkpoint /pubkey /attestation /dns-witness
  handle @kt_paths {
    reverse_proxy 127.0.0.1:8090
  }
  @monarch_paths path ${monarch_allowed_paths}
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
  @metrics_denied path /metrics /metrics/*
  handle @metrics_denied {
    respond 403
  }
  @kt_paths path /add-checkpoint /pubkey /attestation /dns-witness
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
  @monarch_denied path ${monarch_denied_paths}
  handle @monarch_denied {
    respond 403
  }
  @monarch_paths path ${monarch_allowed_paths}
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
  @monarch_denied path ${monarch_denied_paths}
  handle @monarch_denied {
    respond 403
  }
  @kt_paths path /add-checkpoint /pubkey /attestation /dns-witness
  handle @kt_paths {
    reverse_proxy 127.0.0.1:8090
  }
  @monarch_paths path /health /status ${monarch_allowed_paths}
  handle @monarch_paths {
    reverse_proxy 127.0.0.1:18081
  }
  handle /monarch/status {
    rewrite * /status
    reverse_proxy 127.0.0.1:18081
  }
  handle {
    respond 403
  }
}"
    elif [[ "$has_mta" -eq 1 ]]; then
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  @metrics_denied path /metrics /metrics/*
  handle @metrics_denied {
    respond 403
  }
  handle {
    reverse_proxy 127.0.0.1:18080
  }
}"
    elif [[ "$has_kt" -eq 1 ]]; then
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  @metrics_denied path /metrics /metrics/*
  handle @metrics_denied {
    respond 403
  }
  handle {
    reverse_proxy 127.0.0.1:8090
  }
}"
    else
      caddy_snippet="${control_globals}https://:8443 {
  tls ${tls_cert} ${tls_key}
  log {
    output discard
  }
  @monarch_denied path ${monarch_denied_paths}
  handle @monarch_denied {
    respond 403
  }
  @monarch_paths path /health /status ${monarch_allowed_paths}
  handle @monarch_paths {
    reverse_proxy 127.0.0.1:18081
  }
  handle /monarch/status {
    rewrite * /status
    reverse_proxy 127.0.0.1:18081
  }
  handle {
    respond 403
  }
}"
    fi
    _write_atomic "${caddy_dir}/node-8443.caddy" 0640 "$caddy_snippet"
    chown 0:10001 "${caddy_dir}/node-8443.caddy" 2>/dev/null || true
  fi

  local edge_caddy_dir="${NODE_CADDY_SNIPPET_DIR:-${NODE_RUN_DIR}/caddy}"
  local has_arblarg=0 has_social=0 has_ap_relay=0
  role_enabled "$NODE_ROLES" "arblarg_node" && has_arblarg=1
  role_enabled "$NODE_ROLES" "social_pds" && has_social=1
  role_enabled "$NODE_ROLES" "ap_relay" && has_ap_relay=1
  local has_node_apps=0
  if [[ "$has_arblarg" -eq 1 || "$has_social" -eq 1 || "$has_ap_relay" -eq 1 ]]; then
    has_node_apps=1
  fi

  local dns_issuer_block=""
  if [[ -n "${EDGE_SITE_TOKEN:-}" ]]; then
    dns_issuer_block="    issuer acme {
      dir https://acme.zerossl.com/v2/DV90
      email ${node_acme_email}
      dns elektrine
      propagation_delay 5s
      propagation_timeout 90s
    }
"
  fi

  if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
    mkdir -p "$edge_caddy_dir"
    chmod 0750 "$edge_caddy_dir"
    chown 0:10001 "$edge_caddy_dir" 2>/dev/null || true
    local node_host_block=""
    local alt_svc_block='  header {
    Alt-Svc `h3=":443"; ma=86400`
    defer
  }'
    local edge_node_tls_block=""
    local edge_catchall_tls_block=""
    if [[ "$use_edge_ech_caddy" -eq 1 ]]; then
      # Caddyfile.edge configures global `acme_dns elektrine`, per-node `email`, and
      # `ech {$EDGE_ECH_PUBLIC_NAME}`. Keep site blocks free of duplicate issuer lists
      # so Caddy merges the ECH public_name policy cleanly with zero ambiguity.
      edge_node_tls_block=""
      edge_catchall_tls_block="  tls {
    on_demand
  }"
    else
      edge_node_tls_block="  tls {
${dns_issuer_block}    issuer acme {
      dir https://acme.zerossl.com/v2/DV90
      email ${node_acme_email}
      disable_tlsalpn_challenge
    }
  }"
      edge_catchall_tls_block="  tls {
    on_demand
${dns_issuer_block}    issuer acme {
      dir https://acme.zerossl.com/v2/DV90
      email ${node_acme_email}
      disable_tlsalpn_challenge
    }
  }"
    fi
    # When node apps (arblarg_node/social_pds/ap_relay) are also enabled, node-apps.caddy
    # owns the NODE_HOSTNAME site block (and forwards /ohttp + /_edge/* to 127.0.0.1:18082)
    # so Caddy never fails startup with a duplicate site address definition.
    if [[ -n "${NODE_HOSTNAME:-}" && "$has_node_apps" -eq 0 ]]; then
      node_host_block="https://${NODE_HOSTNAME}:18443 {
  bind 127.0.0.1${edge_node_tls_block:+
${edge_node_tls_block}}
  log {
    output discard
  }
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*
  respond @internal_edge 403
${alt_svc_block}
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
${edge_catchall_tls_block}
  log {
    output discard
  }
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*
  respond @internal_edge 403
${alt_svc_block}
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
}"
    _write_atomic "${edge_caddy_dir}/node-edge.caddy" 0640 "$edge_caddy_snippet"
    chown 0:10001 "${edge_caddy_dir}/node-edge.caddy" 2>/dev/null || true
  else
    rm -f "${edge_caddy_dir}/node-edge.caddy"
  fi

  if [[ "$has_node_apps" -eq 1 ]]; then
    mkdir -p "$edge_caddy_dir"
    chmod 0750 "$edge_caddy_dir"
    chown 0:10001 "$edge_caddy_dir" 2>/dev/null || true

    local site_addrs=""
    local extra_on_demand_addrs=""
    local listen_suffix=""
    local bind_line=""
    local tls_block=""
    local extra_tls_block=""
    local apps_alt_svc_block=""
    if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
      listen_suffix=":18443"
      bind_line="  bind 127.0.0.1"
      apps_alt_svc_block='
  header {
    Alt-Svc `h3=":443"; ma=86400`
    defer
  }'
      if [[ "$use_edge_ech_caddy" -eq 1 ]]; then
        tls_block=""
        extra_tls_block="  tls {
    on_demand
  }"
      else
        tls_block="  tls {
${dns_issuer_block}    issuer acme {
      dir https://acme.zerossl.com/v2/DV90
      email ${node_acme_email}
      disable_tlsalpn_challenge
    }
  }"
        extra_tls_block="  tls {
    on_demand
${dns_issuer_block}    issuer acme {
      dir https://acme.zerossl.com/v2/DV90
      email ${node_acme_email}
      disable_tlsalpn_challenge
    }
  }"
      fi
    else
      # Base /etc/caddy/Caddyfile sets global `https_port 18443` for edge_proxy L7 proxying.
      # When running node apps standalone (without elektrine-edge on :443), explicitly bind :443
      # and serve HTTP->HTTPS redirects on :80 so public traffic reaches the node.
      listen_suffix=":443"
      tls_block="  tls {
${dns_issuer_block}    issuer acme {
      dir https://acme.zerossl.com/v2/DV90
      email ${node_acme_email}
    }
  }"
    fi
    local app_site_host=""
    local seen_site_hosts=","
    if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
      # Keep NODE_HOSTNAME eagerly managed (also serving as ECH public_name), while
      # placing additional custom/app domains on an on_demand site block so MX-only
      # NODE_CUSTOM_DOMAINs served by platform edge never eagerly burn ACME rate limits.
      if [[ -n "${NODE_HOSTNAME:-}" ]]; then
        seen_site_hosts="${seen_site_hosts}${NODE_HOSTNAME},"
        site_addrs="https://${NODE_HOSTNAME}${listen_suffix}"
      fi
      for app_site_host in "${NODE_CUSTOM_DOMAIN:-}" "${ARBLARG_DOMAIN:-}" "${SOCIAL_PDS_DOMAIN:-}"; do
        if [[ -n "$app_site_host" && "$seen_site_hosts" != *",${app_site_host},"* ]]; then
          seen_site_hosts="${seen_site_hosts}${app_site_host},"
          if [[ -n "$extra_on_demand_addrs" ]]; then
            extra_on_demand_addrs="${extra_on_demand_addrs}, https://${app_site_host}${listen_suffix}"
          else
            extra_on_demand_addrs="https://${app_site_host}${listen_suffix}"
          fi
        fi
      done
    else
      for app_site_host in "${NODE_HOSTNAME:-}" "${NODE_CUSTOM_DOMAIN:-}" "${ARBLARG_DOMAIN:-}" "${SOCIAL_PDS_DOMAIN:-}"; do
        if [[ -n "$app_site_host" && "$seen_site_hosts" != *",${app_site_host},"* ]]; then
          seen_site_hosts="${seen_site_hosts}${app_site_host},"
          if [[ -n "$site_addrs" ]]; then
            site_addrs="${site_addrs}, https://${app_site_host}${listen_suffix}"
          else
            site_addrs="https://${app_site_host}${listen_suffix}"
          fi
        fi
      done
    fi
    if [[ -z "$site_addrs" ]]; then
      site_addrs="https://${listen_suffix}"
    fi

    local routes="
  @internal_edge path /_edge/tls/allow /_edge/tls/allow/*
  handle @internal_edge {
    respond 403
  }"
    if [[ "${NODE_CONTROL_PLANE_ADMIN_MODE:-}" == "disabled" ]]; then
      routes="${routes}
  @disabled_cp_admin path /api/admin /api/admin/* /_arblarg/api/admin /_arblarg/api/admin/* /_arblarg/admin /_arblarg/admin/*
  handle @disabled_cp_admin {
    respond 403
  }"
    fi
    if [[ "$has_edge" -eq 1 || "$has_ohttp" -eq 1 ]]; then
      routes="${routes}
  @edge_control_paths path /ohttp /ohttp/* /_edge/* /.well-known/ohttp-gateway /.well-known/masque/udp/*
  handle @edge_control_paths {
    reverse_proxy 127.0.0.1:18082 {
      header_up Host {host}
      header_up X-Forwarded-Proto https
      header_up X-Elektrine-Edge-Local-Port {remote_port}
    header_up X-Elektrine-Edge-Local-Proto {http.request.proto}
      header_up -X-Elektrine-Edge-Proxy
      header_up -X-Elektrine-Edge-Source
      header_up -X-Elektrine-Edge-Source-Auth
    }
  }"
    fi
    if [[ "$has_arblarg" -eq 1 ]]; then
      routes="${routes}
  @arblarg_paths path /chat /chat/* /.well-known/_arblarg /.well-known/_arblarg/* /_arblarg/* /invite/*
  handle @arblarg_paths {
    reverse_proxy 127.0.0.1:18410
  }"
    fi
    if [[ "$has_social" -eq 1 ]]; then
      routes="${routes}
  @social_paths path /timeline /timeline/* /.well-known/webfinger /.well-known/nodeinfo /.well-known/atproto-did /.well-known/did.json /nodeinfo/* /users/* /posts/* /activities/* /inbox /@* /xrpc/* /api/v1/* /feed.xml
  handle @social_paths {
    reverse_proxy 127.0.0.1:18420
  }"
    fi
    if [[ "$has_ap_relay" -eq 1 ]]; then
      routes="${routes}
  @ap_relay_paths path /v1/fetch
  handle @ap_relay_paths {
    reverse_proxy 127.0.0.1:18430
  }
  handle /_ap_relay/health {
    rewrite * /health
    reverse_proxy 127.0.0.1:18430
  }"
    fi

    local default_upstream="127.0.0.1:18430"
    if [[ "$has_social" -eq 1 ]]; then
      default_upstream="127.0.0.1:18420"
    elif [[ "$has_arblarg" -eq 1 ]]; then
      default_upstream="127.0.0.1:18410"
    fi

    local standalone_http_block=""
    if [[ "$has_edge" -eq 0 && "$has_ohttp" -eq 0 ]]; then
      standalone_http_block=":80 {
  log {
    output discard
  }
  @valid_host header_regexp Host ^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?::80)?\$
  handle @valid_host {
    redir https://{host}{uri} 308
  }
  handle {
    respond 400
  }
}

"
    fi

    local extra_apps_block=""
    if [[ -n "$extra_on_demand_addrs" ]]; then
      extra_apps_block="

${extra_on_demand_addrs} {${bind_line:+
${bind_line}}${extra_tls_block:+
${extra_tls_block}}
  log {
    output discard
  }${apps_alt_svc_block}${routes}
  handle {
    reverse_proxy ${default_upstream}
  }
}"
    fi

    local apps_caddy_snippet="${standalone_http_block}${site_addrs} {${bind_line:+
${bind_line}}${tls_block:+
${tls_block}}
  log {
    output discard
  }${apps_alt_svc_block}${routes}
  handle {
    reverse_proxy ${default_upstream}
  }
}${extra_apps_block}"
    _write_atomic "${edge_caddy_dir}/node-apps.caddy" 0640 "$apps_caddy_snippet"
    chown 0:10001 "${edge_caddy_dir}/node-apps.caddy" 2>/dev/null || true
  else
    rm -f "${edge_caddy_dir}/node-apps.caddy"
  fi
}

configure_node_ipv6() {
  local iface="${NODE_PUBLIC_IFACE:-}"
  if [[ -z "$iface" ]]; then
    iface="$(detect_public_iface)"
  fi
  NODE_PUBLIC_IFACE="$iface"
  [[ -n "$iface" && "$iface" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || return 0

  # Ensure Router Advertisements stay accepted on the public interface even when
  # net.ipv6.conf.all.forwarding=1 is active for Maid WireGuard exit forwarding.
  if [[ -w "/proc/sys/net/ipv6/conf/${iface}/accept_ra" ]]; then
    printf '2\n' > "/proc/sys/net/ipv6/conf/${iface}/accept_ra" 2>/dev/null || true
  fi

  [[ -n "${NODE_IPV6:-}" ]] || return 0
  command -v ip >/dev/null 2>&1 || return 0

  local prefix_len="64"
  if [[ -n "${NODE_IPV6_PREFIX:-}" && "${NODE_IPV6_PREFIX}" == */* ]]; then
    local parsed_plen="${NODE_IPV6_PREFIX#*/}"
    if [[ "$parsed_plen" =~ ^[0-9]+$ ]] && (( parsed_plen >= 48 && parsed_plen <= 128 )); then
      prefix_len="$parsed_plen"
    fi
  fi

  if ! ip -6 addr show dev "$iface" scope global 2>/dev/null | grep -qiF "$NODE_IPV6"; then
    echo "elektrine-node-bootstrap: configuring static IPv6 ${NODE_IPV6}/${prefix_len} on ${iface}"
    ip -6 addr replace "${NODE_IPV6}/${prefix_len}" dev "$iface" nodad 2>/dev/null \
      || ip -6 addr replace "${NODE_IPV6}/${prefix_len}" dev "$iface" 2>/dev/null || true
  fi

  if ! ip -6 route show default dev "$iface" 2>/dev/null | grep -q '^default'; then
    local v6_gw=""
    local learned_gw=""
    learned_gw="$(ip -6 neigh show dev "$iface" 2>/dev/null | awk '$0 ~ /router/ && $1 ~ /^fe80:/ {print $1; exit}' || true)"

    # Derive the /48 ::1 gateway candidate (e.g. 2602:f41c:0:775::1 -> 2602:f41c:0::1,
    # 2602:f41c:101:28::1 -> 2602:f41c:101::1) used by Servury KVM regions.
    local slash48_gw=""
    local g1="" g2="" g3="" _rest=""
    IFS=':' read -r g1 g2 g3 _rest <<< "$NODE_IPV6"
    if [[ -n "$g1" && -n "$g2" && -n "$g3" && "$g1" =~ ^[0-9a-f]{1,4}$ && "$g2" =~ ^[0-9a-f]{1,4}$ && "$g3" =~ ^[0-9a-f]{1,4}$ ]]; then
      slash48_gw="${g1}:${g2}:${g3}::1"
      if [[ "$slash48_gw" == "$NODE_IPV6" ]]; then
        slash48_gw=""
      fi
    fi

    local -a gw_candidates=()
    [[ -n "$learned_gw" ]] && gw_candidates+=("$learned_gw")
    [[ -n "$slash48_gw" ]] && gw_candidates+=("$slash48_gw")
    gw_candidates+=("fe80::1")

    local cand=""
    if command -v ping >/dev/null 2>&1; then
      for cand in "${gw_candidates[@]}"; do
        if [[ "$cand" != fe80:* ]]; then
          ip -6 route replace "${cand}/128" dev "$iface" 2>/dev/null || true
        fi
        if ping -6 -c 1 -W 1 -I "$iface" "$cand" >/dev/null 2>&1; then
          v6_gw="$cand"
          break
        fi
      done
    fi

    if [[ -z "$v6_gw" ]]; then
      if [[ -n "$learned_gw" ]]; then
        v6_gw="$learned_gw"
      elif [[ -n "$slash48_gw" && "$NODE_IPV6" == 2602:f41c:* ]]; then
        v6_gw="$slash48_gw"
      else
        v6_gw="fe80::1"
      fi
    fi

    if [[ "$v6_gw" != fe80:* ]]; then
      ip -6 route replace "${v6_gw}/128" dev "$iface" 2>/dev/null || true
    fi
    echo "elektrine-node-bootstrap: configuring fallback IPv6 default route via ${v6_gw} on ${iface}"
    ip -6 route replace default via "$v6_gw" dev "$iface" onlink 2>/dev/null || true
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
      local parsed_kt="" seal_bin=""
      if seal_bin="$(_uki_seal_bin 2>/dev/null)"; then
        parsed_kt="$("$seal_bin" node-fetch-kt-pubkey "$kt_url" 2>/dev/null || true)"
      fi
      if [[ -n "$parsed_kt" ]]; then
        NODE_KT_WITNESS_PUBLIC_KEY="$parsed_kt"
        break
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
    local monarch_oracle_key=""
    monarch_oracle_key="$(_derive_role_token "${NODE_API_KEY:-}" "monarch_oracle" 2>/dev/null || true)"
    elapsed=0
    while true; do
      local parsed_monarch="" seal_bin=""
      if seal_bin="$(_uki_seal_bin 2>/dev/null)"; then
        parsed_monarch="$(NODE_HTTP_BEARER_TOKEN="${monarch_oracle_key}" "$seal_bin" node-fetch-monarch-pubkey "$monarch_url" 2>/dev/null || true)"
      fi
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
  local attempt delay=2 payload seal_bin=""
  for attempt in 1 2 3 4 5; do
    payload="$(NODE_ATT_WRITE_REPORT_DATA="$NODE_REPORT_DATA_FILE" build_attestation_metadata "$NODE_HOSTNAME" "$NODE_ROLES" "$NODE_RSPAMD_ENABLED")" || return 1
    seal_bin="$(_uki_seal_bin)" || return 1
    if printf '%s' "$payload" | NODE_HTTP_BEARER_TOKEN="${NODE_API_KEY}" "$seal_bin" node-http-post "$endpoint" 20 >/dev/null; then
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
  local payload seal_bin=""
  payload="$(build_heartbeat_payload "$NODE_ROLES" "$NODE_COMPUTED_ROLE_MASK_DIGEST")" || return 1

  seal_bin="$(_uki_seal_bin)" || return 1
  printf '%s' "$payload" | NODE_HTTP_BEARER_TOKEN="${NODE_API_KEY}" "$seal_bin" node-http-post "$endpoint" 15 >/dev/null
}

restore_node_caddy_cache() {
  local env_file="$1"
  local status_file="${UKI_MOUNT_STATUS_FILE:-/run/elektrine-uki-mount.status}"
  local caddy_dir="${NODE_CADDY_DATA_DIR:-/run/caddy}"
  local seq_file="${NODE_RUN_DIR}/caddy-cache.seq"

  [[ -f "$env_file" && ! -L "$env_file" ]] || return 0
  if [[ -d "${caddy_dir}/certificates" ]] && [[ -n "$(find "${caddy_dir}/certificates" -type f -print -quit 2>/dev/null || true)" ]]; then
    return 0
  fi

  local raw_vault_dev=""
  if [[ -f "$status_file" ]]; then
    raw_vault_dev="$(awk -F= '$1=="raw_vault_dev"{print $2; exit}' "$status_file" 2>/dev/null || true)"
  fi
  if [[ -z "$raw_vault_dev" ]]; then
    return 0
  fi
  if [[ ! -b "$raw_vault_dev" ]]; then
    [[ "${NODE_CADDY_RESTORE_ALLOW_FILE_VAULT:-0}" == "1" && -f "$raw_vault_dev" ]] || return 0
  fi

  local seal_bin=""
  seal_bin="$(_uki_seal_bin 2>/dev/null || true)"
  [[ -n "$seal_bin" && -x "$seal_bin" ]] || return 0

  local caddy_stage=""
  caddy_stage="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-node-caddy-unseal.XXXXXX")"
  chmod 0700 "$caddy_stage"
  if "$seal_bin" raw-unseal \
      --device "$raw_vault_dev" \
      --domain caddy-cache \
      --dest-dir "$caddy_stage" \
      --seq-file "$seq_file" \
      --wrap-key-env "$env_file" >/dev/null 2>&1 \
    && [[ -d "${caddy_stage}/run/caddy" ]]; then
    install -d -m 0700 "$caddy_dir"
    cp -a "${caddy_stage}/run/caddy/." "${caddy_dir}/"
    # Never carry pre-reboot CertMagic issuance locks across boots.
    rm -rf "${caddy_dir}/locks" 2>/dev/null || true
    if [[ "$caddy_dir" == "/run/caddy" ]]; then
      chown -R caddy:caddy /run/caddy 2>/dev/null || true
    fi
    echo "elektrine-node-bootstrap: restored sealed caddy-cache into ${caddy_dir}"
  fi
  rm -rf "$caddy_stage" || true
  return 0
}

restore_node_apps_state() {
  local env_file="$1"
  local status_file="${UKI_MOUNT_STATUS_FILE:-/run/elektrine-uki-mount.status}"
  local apps_dir="${NODE_APPS_STATE_DIR:-/var/lib/elektrine-node-apps}"
  local seq_file="${NODE_APPS_STATE_SEQ_FILE:-${NODE_RUN_DIR}/node-apps-state.seq}"
  local cmdline_file="${UKI_CMDLINE_FILE:-/proc/cmdline}"

  [[ -f "$env_file" && ! -L "$env_file" ]] || return 0
  if [[ -r "$seq_file" && ! -L "$seq_file" ]]; then
    local existing_seq=""
    existing_seq="$(tr -dc '0-9' < "$seq_file" 2>/dev/null || true)"
    if [[ -n "$existing_seq" && "$existing_seq" -gt 0 ]]; then
      return 0
    fi
  fi

  local raw_vault_dev=""
  if [[ -f "$status_file" ]]; then
    raw_vault_dev="$(awk -F= '$1=="raw_vault_dev"{print $2; exit}' "$status_file" 2>/dev/null || true)"
  fi
  if [[ -z "$raw_vault_dev" ]]; then
    return 0
  fi
  if [[ ! -b "$raw_vault_dev" ]]; then
    [[ "${NODE_APPS_RESTORE_ALLOW_FILE_VAULT:-0}" == "1" && -f "$raw_vault_dev" ]] || return 0
  fi

  local seal_bin=""
  seal_bin="$(_uki_seal_bin 2>/dev/null || true)"
  [[ -n "$seal_bin" && -x "$seal_bin" ]] || return 0

  local cmdline_min_seq=""
  if [[ -r "$cmdline_file" ]]; then
    local tok=""
    local -a cmd_tokens=()
    IFS=' ' read -r -a cmd_tokens < "$cmdline_file" || true
    for tok in "${cmd_tokens[@]}"; do
      case "$tok" in
        elektrine.node_apps_min_seq=*)
          local v="${tok#elektrine.node_apps_min_seq=}"
          if [[ "$v" =~ ^[0-9]+$ && "$v" -gt 0 ]]; then
            cmdline_min_seq="$v"
          fi
          ;;
      esac
    done
  fi

  local deferred=0
  if [[ -f "$status_file" ]] && grep -q '^node_apps_state=deferred-awaiting-node-env$' "$status_file" 2>/dev/null; then
    deferred=1
  fi

  local apps_stage=""
  apps_stage="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-node-apps-unseal.XXXXXX")"
  chmod 0700 "$apps_stage"
  local -a unseal_args=(raw-unseal --device "$raw_vault_dev" --domain node-apps-state --dest-dir "$apps_stage" --seq-file "$seq_file" --wrap-key-env "$env_file")
  if [[ -n "$cmdline_min_seq" ]]; then
    unseal_args+=(--min-seq "$cmdline_min_seq")
  fi

  if "$seal_bin" "${unseal_args[@]}" >/dev/null 2>&1 \
    && [[ -d "${apps_stage}/var/lib/elektrine-node-apps" ]]; then
    install -d -m 0750 "$apps_dir"
    cp -a "${apps_stage}/var/lib/elektrine-node-apps/." "${apps_dir}/"
    if [[ "$apps_dir" == "/var/lib/elektrine-node-apps" ]]; then
      chown -R 10001:10001 "$apps_dir" 2>/dev/null || true
    fi
    printf 'node_apps_state=unsealed-raw-wrap\n' >> "$status_file" 2>/dev/null || true
    echo "elektrine-node-bootstrap: restored sealed node-apps-state into ${apps_dir}"
    rm -rf "$apps_stage" || true
    return 0
  fi

  rm -rf "$apps_stage" || true
  if [[ -n "$cmdline_min_seq" || "$deferred" -eq 1 ]]; then
    echo "elektrine-node-bootstrap: ERROR failed to unseal node-apps-state with wrap key (min_seq=${cmdline_min_seq:-none})" >&2
    printf 'node_apps_state=ROLLBACK_REJECTED\n' >> "$status_file" 2>/dev/null || true
    rm -rf "$apps_dir"/* 2>/dev/null || true
    return 1
  fi
  return 0
}

# Fail-closed boot-time anti-rollback floor enforcement for sealed_nvme node apps
# and mail_bridge sealed vault state. Runs after network is online and BEFORE
# arblarg, social-pds, or mail-bridge start so a host replaying an older NVMe
# snapshot (or cutting network to hide the floor) can never boot rolled-back state.
enforce_node_apps_state_floor() {
  local retention="${NODE_APP_RETENTION:-ram}"
  local has_mail_bridge=0
  local has_sealed_node_app=0
  if role_enabled "${NODE_ROLES:-}" "mail_bridge"; then
    has_mail_bridge=1
  fi
  if [[ "$retention" == "sealed_nvme" ]] && { role_enabled "${NODE_ROLES:-}" "arblarg_node" || role_enabled "${NODE_ROLES:-}" "social_pds"; }; then
    has_sealed_node_app=1
  fi
  if [[ "$has_mail_bridge" -eq 0 && "$has_sealed_node_app" -eq 0 ]]; then
    return 0
  fi

  local api_base="${ELEKTRINE_API_BASE_URL%/}"
  local public_id="${NODE_PUBLIC_ID:-}"
  local api_key="${NODE_API_KEY:-}"
  local status_file="${UKI_MOUNT_STATUS_FILE:-/run/elektrine-uki-mount.status}"
  local seq_file="${NODE_APPS_STATE_SEQ_FILE:-${NODE_RUN_DIR}/node-apps-state.seq}"
  local apps_dir="${NODE_APPS_STATE_DIR:-/var/lib/elektrine-node-apps}"

  if [[ -z "$api_base" || -z "$public_id" || -z "$api_key" ]]; then
    echo "elektrine-node-bootstrap: ERROR missing API credentials for sealed_nvme anti-rollback floor check" >&2
    return 1
  fi

  local floor_token=""
  floor_token="$(_derive_role_token "$api_key" "state_floor")" || return 1

  local seal_bin=""
  seal_bin="$(_uki_seal_bin)" || return 1

  local floor_url="${api_base}/api/compute/${public_id}/state-floor"
  local floor_out=""
  if ! floor_out="$(NODE_HTTP_BEARER_TOKEN="$floor_token" "$seal_bin" node-fetch-state-floor "$floor_url" 15)"; then
    echo "elektrine-node-bootstrap: ERROR failed fetching anti-rollback state floor from ${floor_url} (fail-closed)" >&2
    printf 'node_apps_state=FLOOR_UNREACHABLE_REJECTED\n' >> "$status_file" 2>/dev/null || true
    rm -rf "$apps_dir"/* 2>/dev/null || true
    return 1
  fi

  local floor_min_seq floor_sha256
  floor_min_seq="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^min_seq=/){sub(/^min_seq=/,"",$i); print $i; exit}}' <<<"$floor_out")"
  floor_sha256="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^state_sha256=/){sub(/^state_sha256=/,"",$i); print $i; exit}}' <<<"$floor_out")"

  if [[ ! "$floor_min_seq" =~ ^[0-9]+$ ]]; then
    echo "elektrine-node-bootstrap: ERROR malformed anti-rollback state floor output: ${floor_out}" >&2
    rm -rf "$apps_dir"/* 2>/dev/null || true
    return 1
  fi

  if [[ "$floor_min_seq" -eq 0 ]]; then
    return 0
  fi

  local observed_seq="0"
  if [[ -r "$seq_file" && ! -L "$seq_file" ]]; then
    observed_seq="$(tr -dc '0-9' < "$seq_file" 2>/dev/null || echo 0)"
    [[ -n "$observed_seq" ]] || observed_seq="0"
  fi

  if (( observed_seq < floor_min_seq )); then
    echo "elektrine-node-bootstrap: ERROR ELKRAW01 node-apps-state rollback rejected (observed seq=${observed_seq} < floor min_seq=${floor_min_seq})" >&2
    printf 'node_apps_state=ROLLBACK_REJECTED\n' >> "$status_file" 2>/dev/null || true
    rm -rf "$apps_dir"/* 2>/dev/null || true
    return 1
  fi

  if (( observed_seq == floor_min_seq )) && [[ -n "$floor_sha256" && -d "$apps_dir" ]]; then
    local verify_stage=""
    verify_stage="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-floor-verify.XXXXXX")"
    local stage_meta=""
    local stage_uid_args=()
    if [[ "$(id -u)" -eq 0 && "$apps_dir" == "/var/lib/elektrine-node-apps" ]]; then
      stage_uid_args=(--require-uid 10001)
    fi
    stage_meta="$("$seal_bin" stage-tree \
      --src "$apps_dir" \
      --dst "${verify_stage}/var/lib/elektrine-node-apps" \
      ${stage_uid_args[@]+"${stage_uid_args[@]}"} \
      --max-depth 4 \
      --max-file-bytes 4194304 \
      --max-total-bytes 11534336 \
      --max-files 512 2>/dev/null || true)"
    rm -rf "$verify_stage" || true

    local observed_sha256=""
    observed_sha256="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^sha256=/){sub(/^sha256=/,"",$i); print $i; exit}}' <<<"$stage_meta")"
    if [[ "$observed_sha256" != "$floor_sha256" ]]; then
      echo "elektrine-node-bootstrap: ERROR ELKRAW01 node-apps-state hash mismatch at seq=${observed_seq} (expected=${floor_sha256} observed=${observed_sha256:-none})" >&2
      printf 'node_apps_state=STATE_HASH_MISMATCH_REJECTED\n' >> "$status_file" 2>/dev/null || true
      rm -rf "$apps_dir"/* 2>/dev/null || true
      return 1
    fi
  fi

  echo "elektrine-node-bootstrap: verified sealed_nvme anti-rollback floor (seq=${observed_seq} >= min_seq=${floor_min_seq})"
  return 0
}

main() {
  local cmd="${1:-bootstrap}"

  case "$cmd" in
    bootstrap)
      umask 077
      local mount_status="${UKI_MOUNT_STATUS_FILE:-/run/elektrine-uki-mount.status}"
      if [[ -f "$mount_status" ]] && grep -Eq '(ROLLBACK_REJECTED|MISSING_RAW_VAULT_REJECTED)' "$mount_status" 2>/dev/null; then
        echo "elektrine-node-bootstrap: ERROR refusing bootstrap after ELKRAW01 anti-rollback rejection in ${mount_status}" >&2
        return 1
      fi
      mkdir -p "$NODE_RUN_DIR"
      if [[ "$NODE_RUN_DIR" == "/run/elektrine" ]] && command -v getent >/dev/null 2>&1 && getent group elektrine >/dev/null 2>&1; then
        chown 0:10001 "$NODE_RUN_DIR" 2>/dev/null || true
        chmod 0750 "$NODE_RUN_DIR"
      else
        chmod 0755 "$NODE_RUN_DIR"
      fi

      local env_file="${NODE_ENV_PATH:-$NODE_ENV_FILE}"
      if [[ ! -e "$env_file" && ! -L "$env_file" ]]; then
        bootstrap_node_env_from_cmdline "$env_file"
      fi

      load_node_env "$env_file"
      restore_node_apps_state "$env_file"
      enforce_node_apps_state_floor
      restore_node_caddy_cache "$env_file"

      _write_atomic "$NODE_ROLE_MASK_FILE" 0644 "$NODE_COMPUTED_ROLE_MASK_DIGEST"
      echo "elektrine-node-bootstrap: verified roles=${NODE_ROLES} rspamd=${NODE_RSPAMD_ENABLED} role_mask_digest=${NODE_COMPUTED_ROLE_MASK_DIGEST}"

      configure_node_ipv6
      apply_node_firewall
      configure_role_runtime_env
      # Pre-generate the node attestation Ed25519 key BEFORE starting any role
      # daemon (especially UID 0 maid-node) so systemd InaccessiblePaths always
      # overmounts an existing file in every role unit's mount namespace.
      ensure_attestation_ed25519_key "$NODE_ATTEST_KEY_PEM"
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
