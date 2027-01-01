#!/usr/bin/env bash
# Unseals SEV-SNP hardware-bound secrets from an ELKRAW01 raw block vault (or
# hardware-attested RAM bootstrap) into the measured RAM rootfs at boot.
set -euo pipefail

UKI_SEAL_BIN="${UKI_SEAL_BIN:-/usr/local/bin/uki-seal}"
SEV_GUEST_DEV="${SEV_GUEST_DEV:-/dev/sev-guest}"
WG_IMPORT_BIN="${WG_IMPORT_BIN:-/usr/local/libexec/elektrine-uki-import-wireguard}"
WG_KEY_OUT_DIR="${WG_KEY_OUT_DIR:-/run/elektrine-wg}"
SYSTEMD_NET_OUT_DIR="${SYSTEMD_NET_OUT_DIR:-/etc/systemd/network}"
RAW_VAULT_DEV=""
UNSEAL_DIR=""
BOOTSTRAP_NFT_ACTIVE=0
TEMP_NETWORKD_PID=""

cleanup_attested_bootstrap_net() {
  if [[ "$BOOTSTRAP_NFT_ACTIVE" -eq 1 ]] && command -v nft >/dev/null 2>&1; then
    nft delete table inet elektrine_bootstrap_guard 2>/dev/null || true
    BOOTSTRAP_NFT_ACTIVE=0
  fi
  if [[ -n "${TEMP_NETWORKD_PID:-}" ]]; then
    kill "$TEMP_NETWORKD_PID" 2>/dev/null || true
    wait "$TEMP_NETWORKD_PID" 2>/dev/null || true
    TEMP_NETWORKD_PID=""
  fi
}

scrub_monarch_unseal_half() {
  local half_file="${ELEKTRINE_RAM_ROOT:-}/run/elektrine/monarch-unseal-half.bin"
  if [[ -f "$half_file" && ! -L "$half_file" ]]; then
    if command -v shred >/dev/null 2>&1; then
      shred -u -n 1 -z "$half_file" 2>/dev/null || rm -f "$half_file" || true
    else
      dd if=/dev/zero of="$half_file" bs=64 count=1 conv=notrunc 2>/dev/null || true
      rm -f "$half_file" || true
    fi
  fi
}

cleanup() {
  cleanup_attested_bootstrap_net
  scrub_monarch_unseal_half
  if [[ -n "${UNSEAL_DIR:-}" && -d "$UNSEAL_DIR" ]]; then
    rm -rf "$UNSEAL_DIR" || true
  fi
}
trap cleanup EXIT

is_sev_guest_present() {
  [[ -c "$SEV_GUEST_DEV" ]]
}

# Pin origin / webhook URLs strictly to elektrine.com (HTTPS) or WireGuard CGNAT (100.64.0.0/10).
is_allowed_elektrine_url() {
  local raw="$1"
  local dq_re='^"(.*)"$'
  local sq_re="^'(.*)'$"
  local elektrine_re='^https://(api\.|origin\.)?elektrine\.com(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?#@!+,;=%-]*)?$'
  local octet='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
  local wg_cgnat_re="^https?://100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.${octet}\\.${octet}(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?#@!+,;=%-]*)?$"
  # Strip optional matching surrounding single or double quotes before validating.
  if [[ "$raw" =~ $dq_re ]]; then
    raw="${BASH_REMATCH[1]}"
  elif [[ "$raw" =~ $sq_re ]]; then
    raw="${BASH_REMATCH[1]}"
  fi
  [[ "$raw" =~ $elektrine_re ]] && return 0
  [[ "$raw" =~ $wg_cgnat_re ]] && return 0
  return 1
}

# Validates comma-separated IPv4/IPv6 addresses or CIDRs (no shell metacharacters or hostnames).
is_valid_cidr_list() {
  local raw="$1"
  local dq_re='^"(.*)"$'
  local sq_re="^'(.*)'$"
  if [[ "$raw" =~ $dq_re ]]; then
    raw="${BASH_REMATCH[1]}"
  elif [[ "$raw" =~ $sq_re ]]; then
    raw="${BASH_REMATCH[1]}"
  fi
  [[ -n "$raw" ]] || return 1
  local item=""
  local -a items=()
  local v4_re='^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(/([0-9]|[12][0-9]|3[0-2]))?$'
  local v6_re='^[0-9A-Fa-f:]+(/([0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$'
  IFS=',' read -ra items <<<"$raw"
  [[ "${#items[@]}" -gt 0 ]] || return 1
  for item in "${items[@]}"; do
    item="${item//[[:space:]]/}"
    [[ -n "$item" ]] || return 1
    # Reject overly broad CIDRs (0.0.0.0/0, 0.0.0.0/1, 128.0.0.0/1, ::/0, ::/1, etc.)
    # in firewall allow/exempt lists: require IPv4 prefix >= 8 and IPv6 prefix >= 16.
    if [[ "$item" =~ $v4_re ]]; then
      if [[ "$item" == */* ]]; then
        local pfx="${item#*/}"
        (( 10#$pfx >= 8 )) || return 1
      fi
      continue
    elif [[ "$item" == *:* && "$item" =~ $v6_re ]]; then
      if [[ "$item" == */* ]]; then
        local pfx="${item#*/}"
        (( 10#$pfx >= 16 )) || return 1
      fi
      continue
    else
      return 1
    fi
  done
  return 0
}

# Copies strictly non-executable KEY=VALUE lines into `dest`, rejecting
# symlinks, non-allowlisted keys, shell metacharacters, and untrusted URLs.
sanitize_env_file() {
  local src="$1"
  local dest="$2"
  local mode="$3"
  local owner="$4"
  local allow_re="$5"
  local deny_re="${6:-^$}"

  if [[ ! -f "$src" || -L "$src" ]]; then
    return 0
  fi

  mkdir -p "$(dirname "$dest")"
  local tmp
  tmp="$(mktemp "$(dirname "$dest")/.sanitize.XXXXXX")"
  chmod 0600 "$tmp"

  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] || continue

    key="${line%%=*}"
    val="${line#*=}"

    [[ "$key" =~ $allow_re ]] || continue
    [[ "$key" =~ $deny_re ]] && continue

    # KT_WITNESS_LOGS and KT_WITNESS_PEER_PUBKEYS use `name|base64_pubkey` entries
    # separated by `;` (read directly by systemd EnvironmentFile=, never a shell).
    # Validate their exact grammar before the generic metacharacter check.
    if [[ "$key" == "KT_WITNESS_LOGS" || "$key" == "KT_WITNESS_PEER_PUBKEYS" ]]; then
      local kt_logs_re='^[A-Za-z0-9._/-]+\|[A-Za-z0-9+/=]+(;[A-Za-z0-9._/-]+\|[A-Za-z0-9+/=]+)*$'
      local clean_logs="$val"
      local dq_re='^"(.*)"$'
      local sq_re="^'(.*)'$"
      if [[ "$clean_logs" =~ $dq_re ]]; then
        clean_logs="${BASH_REMATCH[1]}"
      elif [[ "$clean_logs" =~ $sq_re ]]; then
        clean_logs="${BASH_REMATCH[1]}"
      fi
      [[ "$clean_logs" =~ $kt_logs_re ]] || continue
      printf '%s=%s\n' "$key" "$clean_logs" >>"$tmp"
      continue
    fi

    # KT_WITNESS_MIN_TREE_SIZE accepts either a single integer or semicolon-separated
    # `origin=size` pairs (read directly by systemd EnvironmentFile=, never a shell).
    if [[ "$key" == "KT_WITNESS_MIN_TREE_SIZE" ]]; then
      local kt_min_re='^([0-9]+|[A-Za-z0-9._/-]+=[0-9]+(;[A-Za-z0-9._/-]+=[0-9]+)*)$'
      local clean_min="$val"
      local dq_re='^"(.*)"$'
      local sq_re="^'(.*)'$"
      if [[ "$clean_min" =~ $dq_re ]]; then
        clean_min="${BASH_REMATCH[1]}"
      elif [[ "$clean_min" =~ $sq_re ]]; then
        clean_min="${BASH_REMATCH[1]}"
      fi
      [[ "$clean_min" =~ $kt_min_re ]] || continue
      printf '%s=%s\n' "$key" "$clean_min" >>"$tmp"
      continue
    fi

    # Reject shell command substitution / chaining / redirection metacharacters.
    if [[ "$val" == *'$'* || "$val" == *'`'* || "$val" == *';'* || "$val" == *'|'* || "$val" == *'&'* || "$val" == *'<'* || "$val" == *'>'* || "$val" == *'\'* ]]; then
      continue
    fi

    # Pin network endpoint URLs so an unmeasured disk cannot redirect traffic to an attacker host.
    case "$key" in
      CONTROL_PLANE_URL|PHOENIX_BASE_URL|MTA_WEBHOOK_URL|EDGE_CONTROL_PLANE_URL|EDGE_ORIGIN_URL|EDGE_OHTTP_GATEWAY_URL|ELEKTRINE_API_BASE_URL|NODE_CONTROL_PLANE_URL|MAIL_BRIDGE_LEASE_URL)
        is_allowed_elektrine_url "$val" || continue
        ;;
      KT_WITNESS_PEER_FLOOR_URLS)
        local peer_csv="$val"
        local dq_re='^"(.*)"$'
        local sq_re="^'(.*)'$"
        if [[ "$peer_csv" =~ $dq_re ]]; then
          peer_csv="${BASH_REMATCH[1]}"
        elif [[ "$peer_csv" =~ $sq_re ]]; then
          peer_csv="${BASH_REMATCH[1]}"
        fi
        local peer_url="" peer_ok=1
        local -a peer_list=()
        IFS=',' read -ra peer_list <<<"$peer_csv"
        if [[ "${#peer_list[@]}" -eq 0 ]]; then
          peer_ok=0
        else
          for peer_url in "${peer_list[@]}"; do
            if ! is_allowed_elektrine_url "$peer_url"; then
              peer_ok=0
              break
            fi
          done
        fi
        [[ "$peer_ok" -eq 1 ]] || continue
        val="$peer_csv"
        ;;
      NODE_CONTROL_PLANE_HOST)
        local cp_host="$val"
        local dq_re='^"(.*)"$'
        local sq_re="^'(.*)'$"
        if [[ "$cp_host" =~ $dq_re ]]; then
          cp_host="${BASH_REMATCH[1]}"
        elif [[ "$cp_host" =~ $sq_re ]]; then
          cp_host="${BASH_REMATCH[1]}"
        fi
        [[ "$cp_host" =~ ^(api\.|origin\.)?elektrine\.com(:[0-9]{1,5})?$ ]] || continue
        val="$cp_host"
        ;;
      ELEKTRINE_PRIMARY_DOMAIN|NODE_CUSTOM_DOMAIN)
        local dom="$val"
        local dq_re='^"(.*)"$'
        local sq_re="^'(.*)'$"
        if [[ "$dom" =~ $dq_re ]]; then
          dom="${BASH_REMATCH[1]}"
        elif [[ "$dom" =~ $sq_re ]]; then
          dom="${BASH_REMATCH[1]}"
        fi
        [[ "$dom" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]] || continue
        val="$dom"
        ;;
      KT_WITNESS_ALLOW_CIDRS|SMTP_RATE_EXEMPT_CIDRS)
        is_valid_cidr_list "$val" || continue
        ;;
      ELEKTRINE_HTTP_API_LISTEN|MONARCH_LISTEN)
        local api_listen="$val"
        local dq_re='^"(.*)"$'
        local sq_re="^'(.*)'$"
        if [[ "$api_listen" =~ $dq_re ]]; then
          api_listen="${BASH_REMATCH[1]}"
        elif [[ "$api_listen" =~ $sq_re ]]; then
          api_listen="${BASH_REMATCH[1]}"
        fi
        # Only permit loopback or WireGuard CGNAT (100.64.0.0/10) for internal MTA/Monarch API listeners
        # (supports comma-separated multi-listener lists such as 127.0.0.1:18080,100.127.250.2:18080).
        local listen_re='^(127\.0\.0\.1|\[::1\]|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}):[0-9]{1,5}$'
        local listen_item="" listen_ok=1
        local -a listen_list=()
        IFS=',' read -ra listen_list <<<"$api_listen"
        if [[ "${#listen_list[@]}" -eq 0 ]]; then
          listen_ok=0
        else
          for listen_item in "${listen_list[@]}"; do
            if [[ ! "$listen_item" =~ $listen_re ]]; then
              listen_ok=0
              break
            fi
          done
        fi
        [[ "$listen_ok" -eq 1 ]] || continue
        val="$api_listen"
        ;;
      EDGE_ACME_EMAIL)
        local acme_email="$val"
        local dq_re='^"(.*)"$'
        local sq_re="^'(.*)'$"
        if [[ "$acme_email" =~ $dq_re ]]; then
          acme_email="${BASH_REMATCH[1]}"
        elif [[ "$acme_email" =~ $sq_re ]]; then
          acme_email="${BASH_REMATCH[1]}"
        fi
        [[ "$acme_email" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || continue
        val="$acme_email"
        ;;
      EDGE_ECH_PUBLIC_NAME)
        local ech_host="$val"
        local dq_re='^"(.*)"$'
        local sq_re="^'(.*)'$"
        if [[ "$ech_host" =~ $dq_re ]]; then
          ech_host="${BASH_REMATCH[1]}"
        elif [[ "$ech_host" =~ $sq_re ]]; then
          ech_host="${BASH_REMATCH[1]}"
        fi
        [[ "$ech_host" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]] || continue
        val="$ech_host"
        ;;
    esac

    printf '%s=%s\n' "$key" "$val" >>"$tmp"
  done <"$src"

  if [[ -n "$owner" && "$owner" != "-" ]]; then
    chown "$owner" "$tmp"
  fi
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$dest"
}

# Hardcoded systemd unit security invariants (ELEKTRINE_HTTP_REQUIRE_HMAC,
# ELEKTRINE_ORACLE_ONLY, MONARCH_DISABLE_LOOPBACK_CONTROL,
# MONARCH_ADMIN_ALLOW_WG_MESH, MONARCH_P256_RA_MODE, SPLIT_MX_RA_MODE,
# SPLIT_MX_ALLOW_SINGLE_BOX_FALLBACK, EDGE_MONARCH_RA_MODE, KT_WITNESS_LISTEN,
# MANAGE_INTERFACE, EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX,
# EDGE_PLATFORM_CERT_DIR, ELEKTRINE_KT_VERIFY_PUBKEY_HEX) are intentionally
# EXCLUDED from these allowlists so unmeasured/replayed env files cannot
# weaken measured UKI systemd unit invariants.
MTA_ENV_ALLOW_RE='^(PHOENIX_BASE_URL|MTA_WEBHOOK_URL|PHOENIX_API_KEY|MTA_INBOUND_API_KEY|MTA_HTTP_API_KEY|MTA_OUTBOUND_API_KEY|MTA_API_KEY|ELEKTRINE_OUTBOUND_API_KEY|ELEKTRINE_HTTP_API_LISTEN|ELEKTRINE_BIND_IPV4|ELEKTRINE_BIND_IPV6|ELEKTRINE_MX_HOSTNAME|ELEKTRINE_MX_ROLE|ELEKTRINE_MX_COUNTRY|ELEKTRINE_PRIMARY_DOMAIN|ELEKTRINE_PRIMARY_DOMAINS|LOCAL_DOMAINS|ELEKTRINE_FRANKING_KEY|ELEKTRINE_REQUIRE_STARTTLS_PORT25|ELEKTRINE_SUBMISSION_LISTEN_587|ELEKTRINE_SMTPS_LISTEN_465|ELEKTRINE_HTTP_SEND_DEADLINE_SECS|MTA_SEAL_ED25519_SEED_HEX|OUTBOUND_SEAL_KEY_ROTATE_SECS|KT_WITNESS_ALLOW_CIDRS|SMTP_RATE_EXEMPT_CIDRS|ELEKTRINE_MX_ENCLAVE_TLS|ELEKTRINE_MX_TLS_SIGNCSR_URL|ELEKTRINE_STATE_SEAL_KEY_HEX|ELEKTRINE_INBOUND_CONTROL_API_KEY|STEALTH_COVER_INTERVAL_SECS|STEALTH_COVER_SINK_ADDR|STEALTH_COVER_FROM_ADDR|MONARCH_FROST_URLS|MONARCH_FROST_API_KEY|MONARCH_FROST_DKIM_GROUP_PUBKEY|MONARCH_FROST_DKIM_VERIFYING_SHARES|MONARCH_FROST_DKIM_THRESHOLD|DKIM_FROST_DOMAIN|DKIM_FROST_SELECTOR|DKIM_FROST_KEY_ID|MONARCH_RSA_DKIM_MODULUS_B64|MONARCH_RSA_DKIM_KEY_ID|MONARCH_RSA_DKIM_DOMAIN|MONARCH_RSA_DKIM_SELECTOR|MONARCH_RSA_DKIM_API_KEY|MONARCH_RSA_DKIM_NODES|SPLIT_MX_ENABLED|SPLIT_MX_ROLE|SPLIT_MX_PEER_ADDR|SPLIT_MX_LISTEN_ADDR|SPLIT_MX_PEER_PUBKEY_HEX|SPLIT_MX_HMAC_KEY|SPLIT_MX_TLS_P256_SHARE_HEX|SPLIT_MX_TLS_P256_PEER_PUB_HEX|SPLIT_MX_TLS_FROST_SHARE_HEX|SPLIT_MX_TLS_FROST_GROUP_PK_HEX|SPLIT_MX_TLS_FROST_PEER_VK_HEX|SPLIT_MX_TLS_CERT_PEM_PATH|SPLIT_MX_RA_ALLOWED_MEASUREMENTS|SPLIT_MX_MAX_DATA_BYTES|SPLIT_MX_SEALED_RECORD_ENABLED|SPLIT_MX_SEALED_RECORD_ALWAYS|SPLIT_MX_SEALED_RECORD_MAX_BYTES)$'
MONARCH_ENV_ALLOW_RE='^(MONARCH_ORACLE_API_KEY|MONARCH_ADMIN_API_KEY|MONARCH_LISTEN|MONARCH_NODE_ID|MONARCH_STATE_WRAP_KEY|MONARCH_FROST_ORACLE_ALLOWED_KEYS|MONARCH_FROST_DNSSEC_ALLOWED_DOMAINS|MONARCH_FROST_DNSSEC_LOCKED_DOMAINS|MONARCH_FROST_DKG_IDENTITY_SEED_HEX|MONARCH_FROST_DKG_PEER_IDENTITIES|MONARCH_FROST_KT_STATE_FILE|MONARCH_FROST_KT_STATE_HMAC_KEY|MONARCH_FROST_KT_LOG_PUBKEY_HEX|MONARCH_FROST_EDGE_CP_STATE_FILE|MONARCH_FROST_EDGE_CP_STATE_HMAC_KEY|MONARCH_FROST_KT_WITNESS_STATE_FILE|MONARCH_FROST_KT_WITNESS_STATE_HMAC_KEY|MONARCH_FROST_REQUIRE_EXISTING_STATE|MONARCH_RSA_DKIM_ALLOWED_KEYS|MONARCH_P256_ACME_ALLOWED_TLS_SPKIS|MONARCH_PSS_IDENTITY_SEED_HEX|MONARCH_PSS_PEER_IDENTITIES|ELEKTRINE_MONARCH_DEADMAN_TTL_SECS|ELEKTRINE_MONARCH_DEADMAN_PUBKEY_HEX|ELEKTRINE_MONARCH_MAX_QUERIES_PER_HOUR|ELEKTRINE_MONARCH_AUTOSEAL_RATE_LIMITED_SPIKE|MONARCH_RA_ALLOWED_EDGE_MEASUREMENTS|ELEKTRINE_HTTP_API_LISTEN)$'
MAID_AGENT_ENV_ALLOW_RE='^(CONTROL_PLANE_URL|MAID_FLEET_REGISTRATION_KEY|NODE_NAME|NODE_LOCATION|NODE_COUNTRY_CODE|NODE_CITY|PUBLIC_IP|ENDPOINT_HOST|ENDPOINT_PORT|WG_INTERFACE|LISTEN_PORT|EGRESS_INTERFACE|EGRESS_INTERFACE6|MAID_WG_IPV6_SUPERNET|POLL_INTERVAL|ENABLE_SSE_PUSH|SSE_STREAM_MAX_TIME|ACTIVE_WINDOW|ATTEST_INTERVAL|MAID_PQ_PSK_PORT|MAID_AGENT_MAX_USERS|DNS_FILTERING_RELAY|MAID_SEND_PEER_DNS_HEADER|MAID_NODE_MODE)$'
KT_WITNESS_ENV_ALLOW_RE='^(KT_WITNESS_NAME|KT_WITNESS_LOG_ORIGIN|KT_WITNESS_LOG_PUBKEY|KT_WITNESS_LOGS|KT_WITNESS_PRIVATE_KEY|KT_WITNESS_PEER_FLOOR_URLS|KT_WITNESS_PEER_PUBKEYS|KT_WITNESS_REQUIRE_PEER_FLOOR|KT_WITNESS_MIN_TREE_SIZE|KT_WITNESS_REQUIRE_EXISTING_STATE|KT_WITNESS_ALLOW_CIDRS|KT_WITNESS_STATE_WRAP_KEY)$'
EDGE_ENV_ALLOW_RE='^(EDGE_SITE_ID|EDGE_SITE_NAME|EDGE_CONTROL_PLANE_URL|EDGE_ORIGIN_URL|EDGE_OHTTP_GATEWAY_URL|EDGE_SITE_TOKEN|EDGE_SITE_HMAC_SECRET|EDGE_CADDY_CACHE_WRAP_KEY|EDGE_OHTTP_KEY_ID|EDGE_ECH_CONFIG_LIST_B64|EDGE_ECH_PUBLIC_NAME|EDGE_ACME_EMAIL|EDGE_PLATFORM_DOMAIN|EDGE_ATOMINE_GATE_ENABLED|EDGE_ATOMINE_DIFFICULTY|EDGE_ATOMINE_POW_ALGORITHM|EDGE_ATOMINE_ARGON2_DIFFICULTY|EDGE_ADAPTIVE_GATE_ENABLED|EDGE_ADAPTIVE_GATE_RPS|EDGE_ADAPTIVE_GATE_PER_SOURCE_RPS|EDGE_ADAPTIVE_GATE_HOLD_SECS|EDGE_ADAPTIVE_GATE_MAX_DIFFICULTY|EDGE_EXEMPT_RATE_LIMIT_PER_MIN|EDGE_VERIFIED_CRAWLER_CIDRS|EDGE_EXTRA_TLS_DOMAINS|EDGE_MAX_CONNECTIONS|EDGE_STREAM_IDLE_TIMEOUT_SECS|EDGE_CACHE_MAX_BYTES|EDGE_CACHE_ENABLED|EDGE_TCP_FORWARDS|EDGE_TCP_MAX_CONNS_PER_IP|EDGE_TCP_CONNECTS_PER_MIN|EDGE_TCP_IDLE_TIMEOUT_SECS|EDGE_XDP_ENABLED|EDGE_XDP_INTERFACE|EDGE_MASQUE_AUTH_TOKEN|EDGE_MASQUE_ALLOWED_TARGETS|EDGE_THRESHOLD_TLS_ENABLED|EDGE_THRESHOLD_TLS_KEY_ID|EDGE_THRESHOLD_TLS_MONARCH_URLS|EDGE_THRESHOLD_TLS_MONARCH_API_KEY|EDGE_THRESHOLD_TLS_GROUP_PUBKEY_HEX|EDGE_MONARCH_RA_ALLOWED_MEASUREMENTS|EDGE_ORIGIN_SEAL_KEY_ID|EDGE_POW_L4_SYNC_LISTEN|EDGE_POW_L4_SYNC_PEERS|EDGE_POW_L4_SYNC_KEY_HEX|EDGE_THRESHOLD_HS_PER_IP_10S|EDGE_THRESHOLD_HS_PER_HOST_10S|EDGE_THRESHOLD_HS_PLATFORM_CONC|EDGE_THRESHOLD_HS_CUSTOMER_CONC|EDGE_H3_ENABLED)$'
CADDY_ACME_ENV_ALLOW_RE='^(EDGE_CONTROL_PLANE_URL|EDGE_SITE_TOKEN|EDGE_ECH_PUBLIC_NAME|EDGE_ACME_EMAIL)$'
EDGE_INGRESS_ENV_ALLOW_RE='^(INGRESS_GRE_IFACE|INGRESS_LOCAL_PUBLIC_IP|INGRESS_REMOTE_PUBLIC_IP|INGRESS_GRE_MTU|INGRESS_FOU_PORT|INGRESS_WG_PORT|INGRESS_WG_PRIVATE_KEY|INGRESS_WG_PEER_PUBLIC_KEY|INGRESS_WG_PRESHARED_KEY|INGRESS_TUNNEL_CIDR|INGRESS_ROUTED_CIDR|INGRESS_PEER_TUNNEL_IP|INGRESS_LOCAL_TUNNEL_IP|INGRESS_TUNNEL_CIDR6|INGRESS_PEER_TUNNEL_IP6|INGRESS_LOCAL_TUNNEL_IP6|INGRESS_ORIGIN_WG_IP)$'
NODE_ENV_ALLOW_RE='^(NODE_PUBLIC_ID|NODE_HOSTNAME|NODE_ROLES|NODE_RSPAMD_ENABLED|NODE_API_KEY|NODE_WEBHOOK_SECRET|ELEKTRINE_API_BASE_URL|NODE_CONTROL_PLANE_URL|NODE_CONTROL_PLANE_HOST|NODE_ROLE_MASK_DIGEST|NODE_ISOLATION_LEVEL|NODE_CONTROL_PLANE_ADMIN_MODE|NODE_CUSTOM_DOMAIN|NODE_IPV6|NODE_IPV6_PREFIX|NODE_PUBLIC_IFACE|NODE_HEARTBEAT_INTERVAL_SECS|NODE_KT_WITNESS_PUBLIC_KEY|NODE_MONARCH_R255_PUBKEY_HEX|NODE_WG_PUBLIC_KEY|NODE_ONION_ADDRESS|EDGE_SITE_TOKEN|EDGE_SITE_HMAC_SECRET|EDGE_CADDY_CACHE_WRAP_KEY|EDGE_OHTTP_GATEWAY_URL|MAID_SERVER_ID|MAID_FLEET_REGISTRATION_KEY|MAID_SEND_PEER_DNS_HEADER|KT_WITNESS_LOG_ORIGIN|KT_WITNESS_LOG_PUBKEY|KT_WITNESS_LOGS|KT_WITNESS_MIN_TREE_SIZE|KT_WITNESS_REQUIRE_EXISTING_STATE|KT_WITNESS_PEER_FLOOR_URLS|KT_WITNESS_PEER_PUBKEYS|KT_WITNESS_REQUIRE_PEER_FLOOR|NODE_APP_RETENTION|NODE_APPS_STATE_WRAP_KEY|ELEKTRINE_STATE_SEAL_KEY_HEX|NODE_THEME_JSON|NODE_THEME_B64|ARBLARG_DOMAIN|ARBLARG_RETENTION_HOURS|ARBLARG_PERSISTENT_IDENTITY|ARBLARG_VOICE_RELAY|ARBLARG_BLOCKED_DOMAINS|SOCIAL_PDS_DOMAIN|SOCIAL_PDS_HANDLE|SOCIAL_PDS_HANDLE_DOMAIN|SOCIAL_PDS_PROFILE_URL|SOCIAL_PDS_CHAR_LIMIT|SOCIAL_PDS_BLOCKED_DOMAINS|AP_RELAY_TOKEN|MAIL_BRIDGE_BIND_MODE|MAIL_BRIDGE_LEASE_URL|MAIL_BRIDGE_WG_IP)$'

copy_regular_tree() {
  local src_root="$1"
  local dest_root="$2"
  local file_mode="$3"
  local owner="$4"
  local dir_mode="${5:-0755}"

  if [[ ! -d "$src_root" || -L "$src_root" ]]; then
    return 0
  fi

  mkdir -p "$dest_root"
  if [[ -n "$owner" && "$owner" != "-" ]]; then
    chown "$owner" "$dest_root"
  fi
  chmod "$dir_mode" "$dest_root"

  local src rel target rel_dir cur part
  local -a parts
  while IFS= read -r -d '' src; do
    rel="${src#"${src_root}/"}"
    target="${dest_root}/${rel}"
    rel_dir="$(dirname "$rel")"
    if [[ "$rel_dir" != "." ]]; then
      cur="$dest_root"
      IFS='/' read -ra parts <<<"$rel_dir"
      for part in "${parts[@]}"; do
        cur="${cur}/${part}"
        mkdir -p "$cur"
        if [[ -n "$owner" && "$owner" != "-" ]]; then
          chown "$owner" "$cur"
        fi
        chmod "$dir_mode" "$cur"
      done
    fi
    cp "$src" "$target"
    if [[ -n "$owner" && "$owner" != "-" ]]; then
      chown "$owner" "$target"
    fi
    chmod "$file_mode" "$target"
  done < <(find -P "$src_root" -xdev -type f ! -type l -print0)
}

install_secrets_from_root() {
  local secret_root="$1"
  local status_file="$2"
  local ram_root="${ELEKTRINE_RAM_ROOT:-}"
  local owner_root="root:root"
  local owner_mta="10001:10001"

  if [[ -n "$ram_root" ]]; then
    owner_root="-"
    owner_mta="-"
  fi

  sanitize_env_file \
    "${secret_root}/etc/elektrine-maid-agent.env" \
    "${ram_root}/etc/elektrine-maid-agent.env" \
    "0600" "$owner_root" \
    "$MAID_AGENT_ENV_ALLOW_RE"

  sanitize_env_file \
    "${secret_root}/etc/elektrine-maid-credentials.env" \
    "${ram_root}/etc/elektrine-maid-credentials.env" \
    "0600" "$owner_root" \
    '^(SERVER_ID|API_KEY)$'

  sanitize_env_file \
    "${secret_root}/opt/elektrine-mta/mta.env" \
    "${ram_root}/opt/elektrine-mta/mta.env" \
    "0600" "$owner_root" \
    "$MTA_ENV_ALLOW_RE"

  sanitize_env_file \
    "${secret_root}/opt/elektrine-monarch/monarch.env" \
    "${ram_root}/opt/elektrine-monarch/monarch.env" \
    "0600" "$owner_root" \
    "$MONARCH_ENV_ALLOW_RE"

  sanitize_env_file \
    "${secret_root}/etc/elektrine-kt-witness.env" \
    "${ram_root}/etc/elektrine-kt-witness.env" \
    "0600" "$owner_mta" \
    "$KT_WITNESS_ENV_ALLOW_RE"

  sanitize_env_file \
    "${secret_root}/etc/elektrine-edge/env" \
    "${ram_root}/etc/elektrine-edge/env" \
    "0600" "$owner_mta" \
    "$EDGE_ENV_ALLOW_RE"

  # Write a least-privilege ACME-only env file for caddy.service so Caddy never
  # receives EDGE_SITE_HMAC_SECRET or EDGE_MASQUE_AUTH_TOKEN.
  sanitize_env_file \
    "${secret_root}/etc/elektrine-edge/env" \
    "${ram_root}/run/elektrine/caddy-acme.env" \
    "0600" "$owner_root" \
    "$CADDY_ACME_ENV_ALLOW_RE"
  if [[ -f "${ram_root}/run/elektrine/caddy-acme.env" ]] && ! grep -q '^EDGE_ACME_EMAIL=' "${ram_root}/run/elektrine/caddy-acme.env" 2>/dev/null; then
    local edge_site_name=""
    if [[ -f "${ram_root}/etc/elektrine-edge/env" ]]; then
      edge_site_name="$(awk -F= '$1=="EDGE_SITE_NAME"{print $2; exit}' "${ram_root}/etc/elektrine-edge/env" 2>/dev/null || true)"
      edge_site_name="${edge_site_name%\"}" ; edge_site_name="${edge_site_name#\"}"
      edge_site_name="${edge_site_name%\'}" ; edge_site_name="${edge_site_name#\'}"
    fi
    if [[ -n "$edge_site_name" && "$edge_site_name" =~ ^[A-Za-z0-9._-]+$ ]]; then
      printf 'EDGE_ACME_EMAIL=acme-%s@elektrine.com\n' "$edge_site_name" >> "${ram_root}/run/elektrine/caddy-acme.env"
    fi
  fi

  sanitize_env_file \
    "${secret_root}/etc/elektrine-edge/ingress.env" \
    "${ram_root}/etc/elektrine-edge/ingress.env" \
    "0600" "$owner_root" \
    "$EDGE_INGRESS_ENV_ALLOW_RE"

  if [[ -f "${secret_root}/run/elektrine/node.env" && ! -L "${secret_root}/run/elektrine/node.env" ]]; then
    sanitize_env_file \
      "${secret_root}/run/elektrine/node.env" \
      "${ram_root}/run/elektrine/node.env" \
      "0600" "$owner_root" \
      "$NODE_ENV_ALLOW_RE"
    if [[ -f "${secret_root}/run/elektrine/node.env.sig" && ! -L "${secret_root}/run/elektrine/node.env.sig" ]]; then
      local sig_size=""
      sig_size="$(wc -c < "${secret_root}/run/elektrine/node.env.sig" 2>/dev/null | tr -dc '0-9' || true)"
      if [[ -n "$sig_size" && "$sig_size" -gt 0 && "$sig_size" -le 4096 ]]; then
        install -d -m 0750 "${ram_root}/run/elektrine"
        cp "${secret_root}/run/elektrine/node.env.sig" "${ram_root}/run/elektrine/node.env.sig"
        if [[ -n "$owner_root" && "$owner_root" != "-" ]]; then
          chown "$owner_root" "${ram_root}/run/elektrine/node.env.sig"
        fi
        chmod 0600 "${ram_root}/run/elektrine/node.env.sig"
      fi
    fi
  elif [[ -f "${secret_root}/etc/elektrine-node/node.env" && ! -L "${secret_root}/etc/elektrine-node/node.env" ]]; then
    sanitize_env_file \
      "${secret_root}/etc/elektrine-node/node.env" \
      "${ram_root}/run/elektrine/node.env" \
      "0600" "$owner_root" \
      "$NODE_ENV_ALLOW_RE"
    if [[ -f "${secret_root}/etc/elektrine-node/node.env.sig" && ! -L "${secret_root}/etc/elektrine-node/node.env.sig" ]]; then
      local sig_size=""
      sig_size="$(wc -c < "${secret_root}/etc/elektrine-node/node.env.sig" 2>/dev/null | tr -dc '0-9' || true)"
      if [[ -n "$sig_size" && "$sig_size" -gt 0 && "$sig_size" -le 4096 ]]; then
        install -d -m 0750 "${ram_root}/run/elektrine"
        cp "${secret_root}/etc/elektrine-node/node.env.sig" "${ram_root}/run/elektrine/node.env.sig"
        if [[ -n "$owner_root" && "$owner_root" != "-" ]]; then
          chown "$owner_root" "${ram_root}/run/elektrine/node.env.sig"
        fi
        chmod 0600 "${ram_root}/run/elektrine/node.env.sig"
      fi
    fi
  fi

  copy_regular_tree "${secret_root}/opt/elektrine/certs" "${ram_root}/opt/elektrine/certs" "0600" "$owner_root" "0755"
  shopt -s nullglob
  local pub_cert
  for pub_cert in "${ram_root}/opt/elektrine/certs"/*.fullchain.pem "${ram_root}/opt/elektrine/certs"/*.crt; do
    chmod 0644 "$pub_cert"
  done
  # Resolve the active MX TLS fullchain/key pair dynamically into /run/elektrine/mx-tls/
  # so elektrine-mta-inbound.service never hardcodes a domain filename.
  local primary_dom="" cert_candidate="" key_candidate=""
  local dom_re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'
  if [[ -f "${ram_root}/opt/elektrine-mta/mta.env" ]]; then
    primary_dom="$(awk -F= '$1=="ELEKTRINE_PRIMARY_DOMAIN"{print $2; exit}' "${ram_root}/opt/elektrine-mta/mta.env" 2>/dev/null | tr -d "\"'[:space:]" || true)"
  fi
  if [[ -n "$primary_dom" && "$primary_dom" =~ $dom_re && -f "${ram_root}/opt/elektrine/certs/${primary_dom}.fullchain.pem" && -f "${ram_root}/opt/elektrine/certs/${primary_dom}.key.pem" ]]; then
    cert_candidate="${ram_root}/opt/elektrine/certs/${primary_dom}.fullchain.pem"
    key_candidate="${ram_root}/opt/elektrine/certs/${primary_dom}.key.pem"
  else
    local -a fullchains=("${ram_root}/opt/elektrine/certs"/*.fullchain.pem)
    if [[ "${#fullchains[@]}" -gt 0 ]]; then
      cert_candidate="${fullchains[0]}"
      key_candidate="${cert_candidate%.fullchain.pem}.key.pem"
    fi
  fi
  if [[ -n "$cert_candidate" && -f "$cert_candidate" && -f "$key_candidate" ]]; then
    install -d -m 0750 "${ram_root}/run/elektrine/mx-tls"
    ln -sf "/opt/elektrine/certs/$(basename "$cert_candidate")" "${ram_root}/run/elektrine/mx-tls/fullchain.pem"
    ln -sf "/opt/elektrine/certs/$(basename "$key_candidate")" "${ram_root}/run/elektrine/mx-tls/privkey.pem"
  fi
  shopt -u nullglob

  # Static primary-domain DKIM keys + live synced DKIM store.
  copy_regular_tree "${secret_root}/opt/elektrine-mta/dkim" "${ram_root}/etc/elektrine/legacy-dkim" "0640" "$owner_mta" "0750"
  if [[ -d "${secret_root}/var/lib/elektrine/dkim" && ! -L "${secret_root}/var/lib/elektrine/dkim" ]]; then
    copy_regular_tree "${secret_root}/var/lib/elektrine/dkim" "${ram_root}/var/lib/elektrine/dkim" "0600" "$owner_mta" "0750"
  fi

  copy_regular_tree "${secret_root}/var/lib/kt-witness" "${ram_root}/var/lib/kt-witness" "0600" "$owner_mta" "0750"

  # Optional operator-delivered SEV-SNP peer measurement pins for mutual RA
  # (monarch <-> edge and Split-MX). Delivered inside the authenticated bootstrap
  # bundle rather than baked into the UKI image to avoid self-measurement cycles.
  if [[ -f "${secret_root}/etc/elektrine/uki_measurements.json" && ! -L "${secret_root}/etc/elektrine/uki_measurements.json" ]]; then
    local pins_size=""
    pins_size="$(wc -c < "${secret_root}/etc/elektrine/uki_measurements.json" 2>/dev/null | tr -dc '0-9' || true)"
    if [[ -n "$pins_size" && "$pins_size" -gt 0 && "$pins_size" -le 1048576 ]]; then
      install -d -m 0755 "${ram_root}/etc/elektrine"
      cp "${secret_root}/etc/elektrine/uki_measurements.json" "${ram_root}/etc/elektrine/uki_measurements.json"
      if [[ -n "$owner_root" && "$owner_root" != "-" ]]; then
        chown "$owner_root" "${ram_root}/etc/elektrine" "${ram_root}/etc/elektrine/uki_measurements.json"
      fi
      chmod 0644 "${ram_root}/etc/elektrine/uki_measurements.json"
    fi
  fi

  if [[ -d "${secret_root}/etc/systemd/network" && ! -L "${secret_root}/etc/systemd/network" ]]; then
    shopt -s nullglob
    local -a auth_net_units=("${secret_root}/etc/systemd/network"/10-elektrine-disk-*.network)
    if [[ "${#auth_net_units[@]}" -gt 0 ]]; then
      # Replace any unauthenticated ELKMTA01 network units once authenticated vault units exist.
      rm -f "${SYSTEMD_NET_OUT_DIR}"/10-elektrine-disk-*.network 2>/dev/null || true
    fi
    local net_src net_base
    for net_src in "${auth_net_units[@]}"; do
      [[ -f "$net_src" && ! -L "$net_src" ]] || continue
      net_base="$(basename "$net_src")"
      [[ "$net_base" =~ ^10-elektrine-disk-[A-Za-z0-9._-]+\.network$ ]] || continue
      install -d -m 0755 "$SYSTEMD_NET_OUT_DIR"
      cp "$net_src" "${SYSTEMD_NET_OUT_DIR}/${net_base}"
      chmod 0644 "${SYSTEMD_NET_OUT_DIR}/${net_base}"
    done
    shopt -u nullglob
  fi

  if [[ -f "${secret_root}/etc/wireguard/wg-mesh.conf" && ! -L "${secret_root}/etc/wireguard/wg-mesh.conf" ]]; then
    if [[ -x "$WG_IMPORT_BIN" ]] && "$WG_IMPORT_BIN" "${secret_root}/etc/wireguard/wg-mesh.conf" "$SYSTEMD_NET_OUT_DIR" "$WG_KEY_OUT_DIR"; then
      printf 'wg_mesh=configured\n' >> "$status_file"
    else
      echo "elektrine-uki-mount-data: ERROR failed to import WireGuard config ${secret_root}/etc/wireguard/wg-mesh.conf" >&2
      printf 'wg_mesh=ERROR\n' >> "$status_file"
      return 1
    fi
  fi
}

resolve_bootstrap_node_id() {
  local raw=""
  if [[ -n "${UKI_BOOTSTRAP_NODE_ID:-}" ]]; then
    raw="$(printf '%s' "$UKI_BOOTSTRAP_NODE_ID" | tr -d '[:space:]')"
  fi
  if [[ -z "$raw" && -r "${UKI_CMDLINE_FILE:-/proc/cmdline}" ]]; then
    local -a cmd_tokens=()
    local tok=""
    IFS=' ' read -r -a cmd_tokens < "${UKI_CMDLINE_FILE:-/proc/cmdline}" || true
    for tok in "${cmd_tokens[@]}"; do
      case "$tok" in
        elektrine.node_id=*)
          raw="${tok#elektrine.node_id=}"
          break
          ;;
      esac
    done
  fi
  if [[ "$raw" =~ ^[A-Za-z0-9._-]{1,128}$ ]]; then
    printf '%s\n' "$raw"
  else
    printf 'unassigned\n'
  fi
}

extract_canonical_node_id_from_dir() {
  local dir="$1"
  local candidate="" f="" key="" val=""
  for f in \
    "${dir}/etc/elektrine-edge/env" \
    "${dir}/opt/elektrine-mta/mta.env" \
    "${dir}/etc/elektrine-maid-agent.env" \
    "${dir}/run/elektrine/node.env" \
    "${dir}/etc/elektrine-node/node.env"; do
    [[ -f "$f" && ! -L "$f" ]] || continue
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%$'\r'}"
      case "$line" in
        EDGE_SITE_NAME=*|ELEKTRINE_MX_HOSTNAME=*|NODE_NAME=*|NODE_HOSTNAME=*)
          val="${line#*=}"
          val="${val#\"}" ; val="${val%\"}"
          val="${val#\'}" ; val="${val%\'}"
          val="$(printf '%s' "$val" | tr -d '[:space:]')"
          if [[ "$val" =~ ^[A-Za-z0-9._-]{1,128}$ ]]; then
            candidate="$val"
            break
          fi
          ;;
      esac
    done < "$f"
    [[ -n "$candidate" ]] && break
  done
  printf '%s\n' "$candidate"
}

bring_up_attested_bootstrap_network() {
  local allow_inbound_8449="${1:-1}"
  if [[ "${UKI_BOOTSTRAP_SKIP_NET:-0}" == "1" ]]; then
    return 0
  fi

  # Apply a strict temporary firewall before bringing up any external interface:
  # allow only loopback, established/related, ICMP/ICMPv6 (NDP/PMTUD), DHCP,
  # and (only when allow_inbound_8449=1) rate-limited inbound TCP 8449.
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet elektrine_bootstrap_guard 2>/dev/null || true
    local nft_8449_rules=""
    if [[ "$allow_inbound_8449" -eq 1 ]]; then
      nft_8449_rules='
    ip protocol tcp tcp dport 8449 ct state new update @bootstrap_rate_v4 { ip saddr limit rate over 30/minute burst 60 packets } counter drop
    ip6 nexthdr tcp tcp dport 8449 ct state new update @bootstrap_rate_v6 { ip6 saddr limit rate over 30/minute burst 60 packets } counter drop
    tcp dport 8449 accept'
    fi
    if nft -f - <<NFT
table inet elektrine_bootstrap_guard {
  set bootstrap_rate_v4 { type ipv4_addr; flags dynamic; timeout 60s; }
  set bootstrap_rate_v6 { type ipv6_addr; flags dynamic; timeout 60s; }
  chain input {
    type filter hook input priority -10; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ip protocol icmp accept
    ip6 nexthdr icmpv6 accept
    udp sport 67 udp dport 68 accept
    udp sport 547 udp dport 546 accept${nft_8449_rules}
  }
  chain forward {
    type filter hook forward priority -10; policy drop;
  }
}
NFT
    then
      BOOTSTRAP_NFT_ACTIVE=1
    else
      echo "elektrine-uki-mount-data: ERROR failed to install temporary bootstrap nftables guard" >&2
      return 1
    fi
  fi

  local networkd_bin=""
  if [[ -x /usr/lib/systemd/systemd-networkd ]]; then
    networkd_bin="/usr/lib/systemd/systemd-networkd"
  elif [[ -x /lib/systemd/systemd-networkd ]]; then
    networkd_bin="/lib/systemd/systemd-networkd"
  fi

  local expect_wg_mesh=0
  if [[ -f "${SYSTEMD_NET_OUT_DIR}/20-elektrine-wg-mesh.netdev" ]]; then
    expect_wg_mesh=1
  fi

  if [[ -n "$networkd_bin" ]]; then
    "$networkd_bin" >/dev/null 2>&1 &
    TEMP_NETWORKD_PID="$!"
    local wait_i=0
    for wait_i in $(seq 1 20); do
      if ip -4 -o addr show scope global 2>/dev/null | grep -q 'inet '; then
        if [[ "$expect_wg_mesh" -eq 0 ]] || ip -4 -o addr show dev wg-mesh 2>/dev/null | grep -q 'inet 100\.'; then
          return 0
        fi
      fi
      sleep 0.5
    done
    if ip -o addr show scope global 2>/dev/null | grep -q 'inet'; then
      return 0
    fi
  fi

  # Fallback: directly apply static Address=/Gateway= from imported 10-elektrine-disk-*.network
  # via iproute2 if standalone systemd-networkd did not configure an address in early boot.
  if command -v ip >/dev/null 2>&1 && ! ip -o addr show scope global 2>/dev/null | grep -q 'inet'; then
    local iface="" netf="" line="" val="" gw="" onlink=0
    iface="$(ip -o link show 2>/dev/null | awk -F': ' '$2 !~ /^(lo|wg|tun|tap|docker|br-)/ {print $2; exit}')"
    if [[ -n "$iface" ]]; then
      ip link set dev "$iface" up 2>/dev/null || true
      shopt -s nullglob
      for netf in "${SYSTEMD_NET_OUT_DIR}"/10-elektrine-disk-*.network; do
        gw=""
        onlink=0
        local route_dest=""
        while IFS= read -r line || [[ -n "$line" ]]; do
          line="${line%$'\r'}"
          case "$line" in
            Address=*)
              val="${line#Address=}"
              ip addr replace "$val" dev "$iface" 2>/dev/null || true
              ;;
            Destination=*)
              route_dest="${line#Destination=}"
              ;;
            Gateway=*)
              if [[ -n "$gw" && ( -z "$route_dest" || "$route_dest" == "0.0.0.0/0" || "$route_dest" == "::/0" ) ]]; then
                local ip_fam=()
                [[ "$gw" == *:* ]] && ip_fam=(-6)
                if [[ "$onlink" -eq 1 ]]; then
                  ip "${ip_fam[@]}" route replace default via "$gw" dev "$iface" onlink 2>/dev/null || true
                else
                  ip "${ip_fam[@]}" route replace default via "$gw" dev "$iface" 2>/dev/null || true
                fi
              fi
              gw="${line#Gateway=}"
              onlink=0
              ;;
            GatewayOnLink=yes|GatewayOnLink=true|GatewayOnLink=1)
              onlink=1
              ;;
            "["*)
              if [[ -n "$gw" && ( -z "$route_dest" || "$route_dest" == "0.0.0.0/0" || "$route_dest" == "::/0" ) ]]; then
                local ip_fam=()
                [[ "$gw" == *:* ]] && ip_fam=(-6)
                if [[ "$onlink" -eq 1 ]]; then
                  ip "${ip_fam[@]}" route replace default via "$gw" dev "$iface" onlink 2>/dev/null || true
                else
                  ip "${ip_fam[@]}" route replace default via "$gw" dev "$iface" 2>/dev/null || true
                fi
              fi
              gw=""
              onlink=0
              route_dest=""
              ;;
          esac
        done < "$netf"
        if [[ -n "$gw" && ( -z "$route_dest" || "$route_dest" == "0.0.0.0/0" || "$route_dest" == "::/0" ) ]]; then
          local ip_fam=()
          [[ "$gw" == *:* ]] && ip_fam=(-6)
          if [[ "$onlink" -eq 1 ]]; then
            ip "${ip_fam[@]}" route replace default via "$gw" dev "$iface" onlink 2>/dev/null || true
          else
            ip "${ip_fam[@]}" route replace default via "$gw" dev "$iface" 2>/dev/null || true
          fi
        fi
      done
      shopt -u nullglob
    fi
  fi
}

find_raw_vault_init_device() {
  if [[ -n "${ELEKTRINE_RAW_VAULT_DEV:-}" && ( -b "${ELEKTRINE_RAW_VAULT_DEV}" || ( "${UKI_INIT_RAW_ALLOW_FILE:-0}" == "1" && -f "${ELEKTRINE_RAW_VAULT_DEV}" ) ) ]]; then
    printf '%s\n' "${ELEKTRINE_RAW_VAULT_DEV}"
    return 0
  fi
  if [[ -b /dev/disk/by-partlabel/elektrine-vault ]]; then
    readlink -f /dev/disk/by-partlabel/elektrine-vault
    return 0
  fi
  local cand=""
  for cand in /dev/vdb /dev/sdb /dev/nvme1n1 /dev/vda /dev/sda /dev/nvme0n1; do
    if [[ -b "$cand" ]]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

run_ram_only_attested_bootstrap() {
  local status_file="$1"
  local bootstrap_pubkey="${UKI_BOOTSTRAP_PUBKEY_FILE:-/etc/elektrine/uki-bootstrap-pubkey.ed25519}"

  if [[ "${UKI_ATTESTED_BOOTSTRAP_DISABLE:-0}" == "1" ]]; then
    printf 'secrets_vault=ATTESTED_BOOTSTRAP_DISABLED\n' >> "$status_file"
    return 1
  fi
  local cmdline_file="${UKI_CMDLINE_FILE:-/proc/cmdline}"
  if [[ -r "$cmdline_file" ]] && grep -qE '(^|[[:space:]])elektrine\.bootstrap_nonce=' "$cmdline_file" 2>/dev/null; then
    return 1
  fi
  if ! is_sev_guest_present || [[ ! -f "$bootstrap_pubkey" || -L "$bootstrap_pubkey" ]]; then
    printf 'secrets_vault=REFUSED_NO_SEV_GUEST\n' >> "$status_file"
    return 1
  fi

  local node_id=""
  node_id="$(resolve_bootstrap_node_id)"
  echo "elektrine-uki-mount-data: entering pure-RAM hardware-attested bootstrap (zero-disk, node_id=${node_id}, listen=${UKI_BOOTSTRAP_LISTEN:-[::]:8449})"

  UNSEAL_DIR="$(mktemp -d "${TMPDIR:-/run}/elektrine-unseal.XXXXXX")"
  chmod 0700 "$UNSEAL_DIR"

  local ram_vault=""
  ram_vault="$(mktemp "${TMPDIR:-/run}/elektrine-sealed-vault.XXXXXX")"
  chmod 0600 "$ram_vault"

  bring_up_attested_bootstrap_network

  if ! "$UKI_SEAL_BIN" bootstrap-listen \
    --node-id "$node_id" \
    --bootstrap-pubkey "$bootstrap_pubkey" \
    --out-vault "$ram_vault" \
    --dest-dir "$UNSEAL_DIR" \
    --listen "${UKI_BOOTSTRAP_LISTEN:-[::]:8449}" \
    --timeout-secs "${UKI_BOOTSTRAP_TIMEOUT_SECS:-300}"; then
    echo "elektrine-uki-mount-data: ERROR pure-RAM hardware-attested bootstrap failed or timed out" >&2
    cleanup_attested_bootstrap_net
    rm -f "$ram_vault" || true
    rm -rf "$UNSEAL_DIR" || true
    UNSEAL_DIR=""
    printf 'secrets_vault=ATTESTED_BOOTSTRAP_FAILED\n' >> "$status_file"
    return 1
  fi

  cleanup_attested_bootstrap_net
  rm -f "$ram_vault" || true

  install_secrets_from_root "$UNSEAL_DIR" "$status_file"

  if [[ -r "$cmdline_file" ]] && grep -qE '(^|[[:space:]])elektrine\.init_raw_vault=1([[:space:]]|$)' "$cmdline_file" 2>/dev/null; then
    local init_dev=""
    init_dev="$(find_raw_vault_init_device || true)"
    if [[ -n "$init_dev" ]]; then
      echo "elektrine-uki-mount-data: initializing ELKRAW01 raw vault on ${init_dev}"
      if "$UKI_SEAL_BIN" raw-init --device "$init_dev" --force >/dev/null 2>&1 \
        && "$UKI_SEAL_BIN" raw-seal --device "$init_dev" --domain secrets --src-dir "$UNSEAL_DIR" >/dev/null 2>&1; then
        local canonical_id=""
        canonical_id="$(extract_canonical_node_id_from_dir "$UNSEAL_DIR")"
        if [[ -n "$canonical_id" ]]; then
          "$UKI_SEAL_BIN" raw-meta-set --device "$init_dev" --node-id "$canonical_id" --network-dir "$SYSTEMD_NET_OUT_DIR" >/dev/null 2>&1 || true
        else
          "$UKI_SEAL_BIN" raw-meta-set --device "$init_dev" --network-dir "$SYSTEMD_NET_OUT_DIR" >/dev/null 2>&1 || true
        fi
        RAW_VAULT_DEV="$init_dev"
        printf 'raw_vault_dev=%s\n' "$init_dev" >> "$status_file"
        printf 'secrets_vault=sealed-raw-initialized (sev-snp-vcek-policy-measurement)\n' >> "$status_file"
        rm -rf "$UNSEAL_DIR" || true
        UNSEAL_DIR=""
        return 0
      else
        echo "elektrine-uki-mount-data: WARN failed to initialize ELKRAW01 on ${init_dev}; continuing RAM-only" >&2
      fi
    fi
  fi

  rm -rf "$UNSEAL_DIR" || true
  UNSEAL_DIR=""
  printf 'secrets_vault=attested-ram-bootstrapped-ephemeral (zero-disk)\n' >> "$status_file"
  return 0
}

discover_raw_vault_device() {
  if [[ ! -x "$UKI_SEAL_BIN" ]]; then
    return 1
  fi
  local -a candidates=()
  if [[ -n "${ELEKTRINE_RAW_VAULT_DEV:-}" && ( -b "${ELEKTRINE_RAW_VAULT_DEV}" || -f "${ELEKTRINE_RAW_VAULT_DEV}" ) ]]; then
    candidates+=("$ELEKTRINE_RAW_VAULT_DEV")
  fi
  if [[ -b /dev/disk/by-partlabel/elektrine-vault ]]; then
    candidates+=("$(readlink -f /dev/disk/by-partlabel/elektrine-vault)")
  fi
  local dev existing seen
  for dev in /dev/vdb /dev/vdb1 /dev/sdb /dev/sdb1 /dev/vda2 /dev/vda1 /dev/sda2 /dev/sda1 /dev/nvme0n1p2 /dev/nvme0n1p1; do
    [[ -b "$dev" ]] && candidates+=("$dev")
  done
  if command -v lsblk >/dev/null 2>&1; then
    while IFS= read -r dev; do
      [[ -b "$dev" ]] || continue
      case "$dev" in
        /dev/loop*|/dev/ram*|/dev/dm-verity*|/dev/zram*|/dev/sr*) continue ;;
      esac
      seen=0
      for existing in ${candidates[@]+"${candidates[@]}"}; do
        if [[ "$existing" == "$dev" ]]; then
          seen=1
          break
        fi
      done
      [[ "$seen" -eq 0 ]] && candidates+=("$dev")
    done < <(lsblk -pnro NAME,TYPE 2>/dev/null | awk '$2=="part" || $2=="disk" {print $1}')
  fi
  for dev in ${candidates[@]+"${candidates[@]}"}; do
    if "$UKI_SEAL_BIN" raw-probe --device "$dev" >/dev/null 2>&1; then
      RAW_VAULT_DEV="$dev"
      return 0
    fi
  done
  return 1
}

resolve_cmdline_min_seqs() {
  local cmdline_file="${UKI_CMDLINE_FILE:-/proc/cmdline}"
  [[ -r "$cmdline_file" ]] || return 0

  local -a cmd_tokens=()
  local tok="" val=""
  IFS=' ' read -r -a cmd_tokens < "$cmdline_file" || true
  for tok in "${cmd_tokens[@]}"; do
    case "$tok" in
      elektrine.node_apps_min_seq=*)
        val="${tok#elektrine.node_apps_min_seq=}"
        if [[ -z "${UKI_NODE_APPS_MIN_SEQ:-}" && "$val" =~ ^[0-9]+$ && "$val" -gt 0 ]]; then
          UKI_NODE_APPS_MIN_SEQ="$val"
        fi
        ;;
      elektrine.secrets_min_seq=*)
        val="${tok#elektrine.secrets_min_seq=}"
        if [[ -z "${UKI_SECRETS_MIN_SEQ:-}" && "$val" =~ ^[0-9]+$ && "$val" -gt 0 ]]; then
          UKI_SECRETS_MIN_SEQ="$val"
        fi
        ;;
      elektrine.kt_witness_min_seq=*)
        val="${tok#elektrine.kt_witness_min_seq=}"
        if [[ -z "${UKI_KT_WITNESS_MIN_SEQ:-}" && "$val" =~ ^[0-9]+$ && "$val" -gt 0 ]]; then
          UKI_KT_WITNESS_MIN_SEQ="$val"
        fi
        ;;
      elektrine.monarch_state_min_seq=*)
        val="${tok#elektrine.monarch_state_min_seq=}"
        if [[ -z "${UKI_MONARCH_STATE_MIN_SEQ:-}" && "$val" =~ ^[0-9]+$ && "$val" -gt 0 ]]; then
          UKI_MONARCH_STATE_MIN_SEQ="$val"
        fi
        ;;
    esac
  done
}

restore_raw_state_slots() {
  local status_file="$1"
  local ram_root="${ELEKTRINE_RAM_ROOT:-}"
  local slot_rc=0

  resolve_cmdline_min_seqs

  # Optional raw-slot Caddy cache restore (zero ext4 mount).
  local caddy_stage=""
  caddy_stage="$(mktemp -d "${TMPDIR:-/run}/elektrine-caddy-unseal.XXXXXX")"
  chmod 0700 "$caddy_stage"
  local caddy_seq_file="${ram_root}/run/elektrine/caddy-cache.seq"
  local -a caddy_unseal_args=(raw-unseal --device "$RAW_VAULT_DEV" --domain caddy-cache --dest-dir "$caddy_stage" --seq-file "$caddy_seq_file")
  if [[ -f "${ram_root}/etc/elektrine-edge/env" && ! -L "${ram_root}/etc/elektrine-edge/env" ]]; then
    caddy_unseal_args+=(--wrap-key-env "${ram_root}/etc/elektrine-edge/env")
  elif [[ -f "${ram_root}/run/elektrine/node.env" && ! -L "${ram_root}/run/elektrine/node.env" ]]; then
    caddy_unseal_args+=(--wrap-key-env "${ram_root}/run/elektrine/node.env")
  fi
  if "$UKI_SEAL_BIN" "${caddy_unseal_args[@]}" >/dev/null 2>&1 \
    && [[ -d "${caddy_stage}/run/caddy" ]]; then
    install -d -m 0700 "${ram_root}/run/caddy"
    cp -a "${caddy_stage}/run/caddy/." "${ram_root}/run/caddy/"
    rm -rf "${ram_root}/run/caddy/locks" 2>/dev/null || true
    if [[ -z "$ram_root" ]]; then
      chown -R caddy:caddy /run/caddy 2>/dev/null || true
    fi
    printf 'caddy_cache=unsealed-raw\n' >> "$status_file"
    if [[ -f "$caddy_seq_file" ]]; then
      local caddy_seq=""
      caddy_seq="$(tr -dc '0-9' < "$caddy_seq_file" 2>/dev/null || true)"
      if [[ -n "$caddy_seq" ]]; then
        printf 'caddy_cache_seq=%s\n' "$caddy_seq" >> "$status_file"
      fi
    fi
  fi
  rm -rf "$caddy_stage" || true

  # Optional raw-slot KT witness state restore (zero ext4 mount).
  local kt_stage=""
  kt_stage="$(mktemp -d "${TMPDIR:-/run}/elektrine-kt-unseal.XXXXXX")"
  chmod 0700 "$kt_stage"
  local kt_seq_file="${ram_root}/run/elektrine/kt-witness-state.seq"
  local -a kt_unseal_args=(raw-unseal --device "$RAW_VAULT_DEV" --domain kt-witness-state --dest-dir "$kt_stage" --seq-file "$kt_seq_file")
  if [[ -f "${ram_root}/etc/elektrine-kt-witness.env" && ! -L "${ram_root}/etc/elektrine-kt-witness.env" ]]; then
    kt_unseal_args+=(--wrap-key-env "${ram_root}/etc/elektrine-kt-witness.env")
  elif [[ -f "${ram_root}/run/elektrine/role-env/kt-witness.env" && ! -L "${ram_root}/run/elektrine/role-env/kt-witness.env" ]]; then
    kt_unseal_args+=(--wrap-key-env "${ram_root}/run/elektrine/role-env/kt-witness.env")
  fi
  local kt_min_seq_enforced=0
  if [[ -n "${UKI_KT_WITNESS_MIN_SEQ:-}" && "${UKI_KT_WITNESS_MIN_SEQ}" =~ ^[0-9]+$ && "${UKI_KT_WITNESS_MIN_SEQ}" -gt 0 ]]; then
    kt_unseal_args+=(--min-seq "${UKI_KT_WITNESS_MIN_SEQ}")
    kt_min_seq_enforced=1
  fi
  if "$UKI_SEAL_BIN" "${kt_unseal_args[@]}" >/dev/null 2>&1 \
    && [[ -f "${kt_stage}/var/lib/kt-witness/state.json" && ! -L "${kt_stage}/var/lib/kt-witness/state.json" ]]; then
    local dest_dir="${ram_root}/var/lib/kt-witness"
    local dest_file="${dest_dir}/state.json"
    install -d -m 0750 "$dest_dir"
    cp "${kt_stage}/var/lib/kt-witness/state.json" "$dest_file"
    chmod 0600 "$dest_file"
    if [[ -z "$ram_root" ]]; then
      chown 10001:10001 "$dest_dir" "$dest_file" 2>/dev/null || true
    fi
    printf 'kt_witness_state=unsealed-raw\n' >> "$status_file"
    if [[ -f "$kt_seq_file" ]]; then
      local kt_seq=""
      kt_seq="$(tr -dc '0-9' < "$kt_seq_file" 2>/dev/null || true)"
      if [[ -n "$kt_seq" ]]; then
        printf 'kt_witness_seq=%s\n' "$kt_seq" >> "$status_file"
      fi
    fi
  elif [[ "$kt_min_seq_enforced" -eq 1 ]]; then
    echo "elektrine-uki-mount-data: ERROR kt-witness-state raw-unseal failed anti-rollback floor (--min-seq ${UKI_KT_WITNESS_MIN_SEQ})" >&2
    printf 'kt_witness_state=ROLLBACK_REJECTED\n' >> "$status_file"
    slot_rc=1
  else
    printf 'kt_witness_state=missing-or-unreadable-raw\n' >> "$status_file"
  fi
  rm -rf "$kt_stage" || true

  # Optional raw-slot sovereign node apps state restore (arblarg_node / social_pds / mail_bridge).
  local apps_stage=""
  apps_stage="$(mktemp -d "${TMPDIR:-/run}/elektrine-node-apps-unseal.XXXXXX")"
  chmod 0700 "$apps_stage"
  local apps_seq_file="${ram_root}/run/elektrine/node-apps-state.seq"
  local apps_node_env="${ram_root}/run/elektrine/node.env"
  local -a apps_unseal_args=(raw-unseal --device "$RAW_VAULT_DEV" --domain node-apps-state --dest-dir "$apps_stage" --seq-file "$apps_seq_file")
  if [[ -f "$apps_node_env" && ! -L "$apps_node_env" ]]; then
    apps_unseal_args+=(--wrap-key-env "$apps_node_env")
  fi
  local apps_min_seq_enforced=0
  if [[ -n "${UKI_NODE_APPS_MIN_SEQ:-}" && "${UKI_NODE_APPS_MIN_SEQ}" =~ ^[0-9]+$ && "${UKI_NODE_APPS_MIN_SEQ}" -gt 0 ]]; then
    apps_unseal_args+=(--min-seq "${UKI_NODE_APPS_MIN_SEQ}")
    apps_min_seq_enforced=1
  fi
  local defer_node_apps_to_bootstrap=0
  if [[ "${cmdline_node_bootstrap:-0}" -eq 1 && ! -f "$apps_node_env" ]]; then
    local apps_binding=""
    apps_binding="$("$UKI_SEAL_BIN" raw-binding --device "$RAW_VAULT_DEV" --domain node-apps-state 2>/dev/null || true)"
    if [[ "$apps_binding" == *"binding=vcek-policy-tcb-wrap"* ]]; then
      defer_node_apps_to_bootstrap=1
    fi
  fi
  if [[ "$defer_node_apps_to_bootstrap" -eq 1 ]]; then
    printf 'node_apps_state=deferred-awaiting-node-env\n' >> "$status_file"
  elif "$UKI_SEAL_BIN" "${apps_unseal_args[@]}" >/dev/null 2>&1 \
    && [[ -d "${apps_stage}/var/lib/elektrine-node-apps" ]]; then
    local apps_dest="${ram_root}/var/lib/elektrine-node-apps"
    install -d -m 0750 "$apps_dest"
    cp -a "${apps_stage}/var/lib/elektrine-node-apps/." "${apps_dest}/"
    if [[ -z "$ram_root" ]]; then
      chown -R 10001:10001 "$apps_dest" 2>/dev/null || true
    fi
    printf 'node_apps_state=unsealed-raw\n' >> "$status_file"
    if [[ -f "$apps_seq_file" ]]; then
      local apps_seq=""
      apps_seq="$(tr -dc '0-9' < "$apps_seq_file" 2>/dev/null || true)"
      if [[ -n "$apps_seq" ]]; then
        printf 'node_apps_state_seq=%s\n' "$apps_seq" >> "$status_file"
      fi
    fi
  elif [[ "$apps_min_seq_enforced" -eq 1 ]]; then
    echo "elektrine-uki-mount-data: ERROR node-apps-state raw-unseal failed anti-rollback floor (--min-seq ${UKI_NODE_APPS_MIN_SEQ})" >&2
    printf 'node_apps_state=ROLLBACK_REJECTED\n' >> "$status_file"
    slot_rc=1
  fi
  rm -rf "$apps_stage" || true

  # Optional raw-slot MTA runtime state restore (Bayes, enclave MX TLS, runtime DKIM).
  local mta_stage=""
  mta_stage="$(mktemp -d "${TMPDIR:-/run}/elektrine-mta-state-unseal.XXXXXX")"
  chmod 0700 "$mta_stage"
  local mta_seq_file="${ram_root}/run/elektrine/mta-state.seq"
  local -a mta_unseal_args=(raw-unseal --device "$RAW_VAULT_DEV" --domain mta-state --dest-dir "$mta_stage" --seq-file "$mta_seq_file")
  if [[ -f "${ram_root}/opt/elektrine-mta/mta.env" && ! -L "${ram_root}/opt/elektrine-mta/mta.env" ]]; then
    mta_unseal_args+=(--wrap-key-env "${ram_root}/opt/elektrine-mta/mta.env")
  elif [[ -f "${ram_root}/run/elektrine/role-env/mta.env" && ! -L "${ram_root}/run/elektrine/role-env/mta.env" ]]; then
    mta_unseal_args+=(--wrap-key-env "${ram_root}/run/elektrine/role-env/mta.env")
  fi
  if "$UKI_SEAL_BIN" "${mta_unseal_args[@]}" >/dev/null 2>&1; then
    local restored_mta=0
    if [[ -d "${mta_stage}/run/elektrine/mta-state" ]]; then
      local mta_state_dest="${ram_root}/run/elektrine/mta-state"
      install -d -m 0750 "$mta_state_dest"
      cp -a "${mta_stage}/run/elektrine/mta-state/." "${mta_state_dest}/"
      if [[ -z "$ram_root" ]]; then
        chown -R 10001:10001 "$mta_state_dest" 2>/dev/null || true
      fi
      restored_mta=1
    fi
    if [[ -d "${mta_stage}/var/lib/elektrine/dkim" ]]; then
      local dkim_dest="${ram_root}/var/lib/elektrine/dkim"
      install -d -m 0750 "$dkim_dest"
      cp -a "${mta_stage}/var/lib/elektrine/dkim/." "${dkim_dest}/"
      if [[ -z "$ram_root" ]]; then
        chown -R 10001:10001 "$dkim_dest" 2>/dev/null || true
      fi
      restored_mta=1
    fi
    if [[ "$restored_mta" -eq 1 ]]; then
      printf 'mta_state=unsealed-raw\n' >> "$status_file"
      if [[ -f "$mta_seq_file" ]]; then
        local mta_seq=""
        mta_seq="$(tr -dc '0-9' < "$mta_seq_file" 2>/dev/null || true)"
        if [[ -n "$mta_seq" ]]; then
          printf 'mta_state_seq=%s\n' "$mta_seq" >> "$status_file"
        fi
      fi
    fi
  fi
  rm -rf "$mta_stage" || true

  # Raw-slot Monarch anti-rollback state restore (/var/lib/elektrine-monarch).
  local monarch_stage=""
  monarch_stage="$(mktemp -d "${TMPDIR:-/run}/elektrine-monarch-state-unseal.XXXXXX")"
  chmod 0700 "$monarch_stage"
  local monarch_seq_file="${ram_root}/run/elektrine/monarch-state.seq"
  local monarch_anti_rollback_env="${ram_root}/run/elektrine/monarch-anti-rollback.env"
  local monarch_env_file=""
  local -a monarch_unseal_args=(raw-unseal --device "$RAW_VAULT_DEV" --domain monarch-state --dest-dir "$monarch_stage" --seq-file "$monarch_seq_file")
  if [[ -f "${ram_root}/opt/elektrine-monarch/monarch.env" && ! -L "${ram_root}/opt/elektrine-monarch/monarch.env" ]]; then
    monarch_env_file="${ram_root}/opt/elektrine-monarch/monarch.env"
    monarch_unseal_args+=(--wrap-key-env "$monarch_env_file")
  elif [[ -f "${ram_root}/run/elektrine/role-env/monarch.env" && ! -L "${ram_root}/run/elektrine/role-env/monarch.env" ]]; then
    monarch_env_file="${ram_root}/run/elektrine/role-env/monarch.env"
    monarch_unseal_args+=(--wrap-key-env "$monarch_env_file")
  fi
  local monarch_min_seq_enforced=0
  if [[ -n "${UKI_MONARCH_STATE_MIN_SEQ:-}" && "${UKI_MONARCH_STATE_MIN_SEQ}" =~ ^[0-9]+$ && "${UKI_MONARCH_STATE_MIN_SEQ}" -gt 0 ]]; then
    monarch_unseal_args+=(--min-seq "${UKI_MONARCH_STATE_MIN_SEQ}")
    monarch_min_seq_enforced=1
  fi
  local monarch_require_existing=0
  if [[ -n "$monarch_env_file" ]] && grep -qE '^MONARCH_FROST_REQUIRE_EXISTING_STATE=["'\'']?(1|true|TRUE|yes|YES)["'\'']?$' "$monarch_env_file" 2>/dev/null; then
    monarch_require_existing=1
  fi
  if "$UKI_SEAL_BIN" "${monarch_unseal_args[@]}" >/dev/null 2>&1 \
    && [[ -d "${monarch_stage}/var/lib/elektrine-monarch" && ! -L "${monarch_stage}/var/lib/elektrine-monarch" ]] \
    && [[ -n "$(find -P "${monarch_stage}/var/lib/elektrine-monarch" -maxdepth 2 -type f ! -type l -print -quit 2>/dev/null || true)" ]]; then
    local monarch_state_dest="${ram_root}/var/lib/elektrine-monarch"
    install -d -m 0750 "$monarch_state_dest"
    cp -a "${monarch_stage}/var/lib/elektrine-monarch/." "${monarch_state_dest}/"
    if [[ -z "$ram_root" ]]; then
      chown -R 10001:10001 "$monarch_state_dest" 2>/dev/null || true
    fi
    printf 'monarch_state=unsealed-raw\n' >> "$status_file"
    if [[ -f "$monarch_seq_file" ]]; then
      local monarch_seq=""
      monarch_seq="$(tr -dc '0-9' < "$monarch_seq_file" 2>/dev/null || true)"
      if [[ -n "$monarch_seq" ]]; then
        printf 'monarch_state_seq=%s\n' "$monarch_seq" >> "$status_file"
      fi
    fi
    # Emit boot-verified anti-rollback env marker so elektrine-monarch.service
    # enforces MONARCH_FROST_REQUIRE_EXISTING_STATE=1 after existing state or
    # a non-zero monarch_state_min_seq floor is unsealed (without breaking
    # first-boot provisioning when no state slot exists yet).
    install -d -m 0755 "$(dirname "$monarch_anti_rollback_env")"
    printf 'MONARCH_FROST_REQUIRE_EXISTING_STATE=1\n' > "$monarch_anti_rollback_env"
    chmod 0600 "$monarch_anti_rollback_env"
  elif [[ "$monarch_min_seq_enforced" -eq 1 || "$monarch_require_existing" -eq 1 ]]; then
    if [[ "$monarch_min_seq_enforced" -eq 1 ]]; then
      echo "elektrine-uki-mount-data: ERROR monarch-state raw-unseal failed anti-rollback floor (--min-seq ${UKI_MONARCH_STATE_MIN_SEQ})" >&2
    else
      echo "elektrine-uki-mount-data: ERROR monarch-state raw-unseal failed while MONARCH_FROST_REQUIRE_EXISTING_STATE is enabled" >&2
    fi
    printf 'monarch_state=ROLLBACK_REJECTED\n' >> "$status_file"
    slot_rc=1
  else
    printf 'monarch_state=missing-or-unreadable-raw\n' >> "$status_file"
  fi
  rm -rf "$monarch_stage" || true

  return "$slot_rc"
}

load_from_raw_vault_device() {
  local status_file="$1"
  local ram_root="${ELEKTRINE_RAM_ROOT:-}"

  resolve_cmdline_min_seqs

  printf 'raw_vault_dev=%s\n' "$RAW_VAULT_DEV" >> "$status_file"
  printf 'storage_mode=raw-block-no-ext4\n' >> "$status_file"

  local raw_node_id=""
  raw_node_id="$("$UKI_SEAL_BIN" raw-meta-get --device "$RAW_VAULT_DEV" --out-network-dir "$SYSTEMD_NET_OUT_DIR" 2>/dev/null | head -n1 | tr -d '\r\n' || true)"
  if [[ -n "$raw_node_id" && -z "${UKI_BOOTSTRAP_NODE_ID:-}" ]]; then
    UKI_BOOTSTRAP_NODE_ID="$raw_node_id"
  fi

  if ! is_sev_guest_present; then
    echo "elektrine-uki-mount-data: ERROR raw vault present on ${RAW_VAULT_DEV} but ${SEV_GUEST_DEV} is unavailable" >&2
    printf 'secrets_vault=REFUSED_NO_SEV_GUEST\n' >> "$status_file"
    return 1
  fi

  UNSEAL_DIR="$(mktemp -d "${TMPDIR:-/run}/elektrine-unseal.XXXXXX")"
  chmod 0700 "$UNSEAL_DIR"

  local secrets_seq_file="${ram_root}/run/elektrine/secrets.seq"
  local monarch_half_file="${ram_root}/run/elektrine/monarch-unseal-half.bin"
  local -a secrets_unseal_args=(raw-unseal --device "$RAW_VAULT_DEV" --domain secrets --dest-dir "$UNSEAL_DIR" --seq-file "$secrets_seq_file")
  if [[ -f "$monarch_half_file" && ! -L "$monarch_half_file" ]]; then
    secrets_unseal_args+=(--monarch-half-file "$monarch_half_file")
  fi
  local secrets_min_seq_enforced=0
  if [[ -n "${UKI_SECRETS_MIN_SEQ:-}" && "${UKI_SECRETS_MIN_SEQ}" =~ ^[0-9]+$ && "${UKI_SECRETS_MIN_SEQ}" -gt 0 ]]; then
    secrets_unseal_args+=(--min-seq "${UKI_SECRETS_MIN_SEQ}")
    secrets_min_seq_enforced=1
  fi

  if "$UKI_SEAL_BIN" "${secrets_unseal_args[@]}" >/dev/null 2>&1; then
    install_secrets_from_root "$UNSEAL_DIR" "$status_file"
    rm -rf "$UNSEAL_DIR" || true
    UNSEAL_DIR=""
    printf 'secrets_vault=sealed-raw (sev-snp-vcek-policy-measurement)\n' >> "$status_file"
    if [[ -f "$secrets_seq_file" ]]; then
      local secrets_seq=""
      secrets_seq="$(tr -dc '0-9' < "$secrets_seq_file" 2>/dev/null || true)"
      if [[ -n "$secrets_seq" ]]; then
        printf 'secrets_seq=%s\n' "$secrets_seq" >> "$status_file"
      fi
    fi
  elif [[ "$secrets_min_seq_enforced" -eq 1 ]]; then
    rm -rf "$UNSEAL_DIR" || true
    UNSEAL_DIR=""
    echo "elektrine-uki-mount-data: ERROR secrets raw-unseal failed anti-rollback floor (--min-seq ${UKI_SECRETS_MIN_SEQ}); refusing fallback to attested bootstrap" >&2
    printf 'secrets_vault=ROLLBACK_REJECTED\n' >> "$status_file"
    return 1
  else
    rm -rf "$UNSEAL_DIR" || true
    UNSEAL_DIR=""
    local bootstrap_pubkey="${UKI_BOOTSTRAP_PUBKEY_FILE:-/etc/elektrine/uki-bootstrap-pubkey.ed25519}"
    if [[ "${UKI_ATTESTED_BOOTSTRAP_DISABLE:-0}" == "1" || ! -f "$bootstrap_pubkey" || -L "$bootstrap_pubkey" ]]; then
      echo "elektrine-uki-mount-data: ERROR failed to unseal raw vault on ${RAW_VAULT_DEV}" >&2
      printf 'secrets_vault=FAILED\n' >> "$status_file"
      return 1
    fi

    local node_id=""
    node_id="$(resolve_bootstrap_node_id)"
    echo "elektrine-uki-mount-data: entering raw-vault attested RAM bootstrap (dev=${RAW_VAULT_DEV}, node_id=${node_id}, listen=${UKI_BOOTSTRAP_LISTEN:-[::]:8449})"
    UNSEAL_DIR="$(mktemp -d "${TMPDIR:-/run}/elektrine-unseal.XXXXXX")"
    chmod 0700 "$UNSEAL_DIR"
    local ram_vault=""
    ram_vault="$(mktemp "${TMPDIR:-/run}/elektrine-sealed-vault.XXXXXX")"
    chmod 0600 "$ram_vault"

    bring_up_attested_bootstrap_network
    if ! "$UKI_SEAL_BIN" bootstrap-listen \
      --node-id "$node_id" \
      --bootstrap-pubkey "$bootstrap_pubkey" \
      --out-vault "$ram_vault" \
      --dest-dir "$UNSEAL_DIR" \
      --listen "${UKI_BOOTSTRAP_LISTEN:-[::]:8449}" \
      --timeout-secs "${UKI_BOOTSTRAP_TIMEOUT_SECS:-300}"; then
      echo "elektrine-uki-mount-data: ERROR raw-vault attested RAM bootstrap failed or timed out" >&2
      cleanup_attested_bootstrap_net
      rm -f "$ram_vault" || true
      rm -rf "$UNSEAL_DIR" || true
      UNSEAL_DIR=""
      printf 'secrets_vault=ATTESTED_BOOTSTRAP_FAILED\n' >> "$status_file"
      return 1
    fi
    cleanup_attested_bootstrap_net
    rm -f "$ram_vault" || true

    # Seal directly from RAM via `raw-seal` so the ELKRAW01 slot sequence number is
    # cryptographically bound into the ELKUKI01 AEAD AAD & payload (flag 0x01).
    local -a raw_seal_args=(raw-seal --device "$RAW_VAULT_DEV" --domain secrets --src-dir "$UNSEAL_DIR")
    if [[ -f "$monarch_half_file" && ! -L "$monarch_half_file" ]]; then
      raw_seal_args+=(--monarch-half-file "$monarch_half_file")
    fi
    if ! "$UKI_SEAL_BIN" "${raw_seal_args[@]}"; then
      rm -rf "$UNSEAL_DIR" || true
      UNSEAL_DIR=""
      printf 'secrets_vault=ATTESTED_BOOTSTRAP_FAILED\n' >> "$status_file"
      return 1
    fi

    local canonical_id=""
    canonical_id="$(extract_canonical_node_id_from_dir "$UNSEAL_DIR")"
    if [[ -n "$canonical_id" ]]; then
      "$UKI_SEAL_BIN" raw-meta-set --device "$RAW_VAULT_DEV" --node-id "$canonical_id" --network-dir "$SYSTEMD_NET_OUT_DIR" >/dev/null 2>&1 || true
    fi

    install_secrets_from_root "$UNSEAL_DIR" "$status_file"
    rm -rf "$UNSEAL_DIR" || true
    UNSEAL_DIR=""
    printf 'secrets_vault=attested-ram-bootstrapped-and-sealed-raw (sev-snp-vcek-policy-measurement)\n' >> "$status_file"
  fi

  if ! restore_raw_state_slots "$status_file"; then
    # Fail closed: scrub ALL already-installed runtime env, certs, DKIM, and WG
    # files so no downstream daemon can start with unsealed secrets after a
    # state-slot rollback rejection.
    local ram_root="${ELEKTRINE_RAM_ROOT:-}"
    rm -f \
      "${ram_root}/etc/elektrine-kt-witness.env" \
      "${ram_root}/etc/elektrine-maid-agent.env" \
      "${ram_root}/etc/elektrine-maid-credentials.env" \
      "${ram_root}/opt/elektrine-mta/mta.env" \
      "${ram_root}/opt/elektrine-monarch/monarch.env" \
      "${ram_root}/etc/elektrine-edge/env" \
      "${ram_root}/etc/elektrine-edge/ingress.env" \
      "${ram_root}/run/elektrine/caddy-acme.env" \
      "${ram_root}/run/elektrine/monarch-anti-rollback.env" \
      "${ram_root}/run/elektrine/node.env" \
      "${ram_root}/etc/elektrine/uki_measurements.json" \
      "${SYSTEMD_NET_OUT_DIR}"/20-elektrine-wg-mesh.* 2>/dev/null || true
    rm -rf \
      "${ram_root}/opt/elektrine/certs" \
      "${ram_root}/run/elektrine/mx-tls" \
      "${ram_root}/var/lib/elektrine/dkim" \
      "${ram_root}/var/lib/elektrine-monarch" \
      "${ram_root}/etc/elektrine/legacy-dkim" \
      "${WG_KEY_OUT_DIR}" 2>/dev/null || true
    return 1
  fi
}

resolve_cmdline_policy() {
  local cmdline_file="${UKI_CMDLINE_FILE:-/proc/cmdline}"
  if [[ -r "$cmdline_file" ]]; then
    if grep -qE '(^|[[:space:]])elektrine\.require_smt_disabled=(1|true)([[:space:]]|$)' "$cmdline_file" 2>/dev/null; then
      export UKI_REQUIRE_SMT_DISABLED=1
    fi
    if grep -qE '(^|[[:space:]])elektrine\.require_min_seq=(1|true)([[:space:]]|$)' "$cmdline_file" 2>/dev/null; then
      export UKI_REQUIRE_MIN_SEQ=1
    fi
  fi
  if [[ "${UKI_REQUIRE_MIN_SEQ:-0}" == "1" ]]; then
    if [[ -z "${UKI_SECRETS_MIN_SEQ:-}" ]]; then
      export UKI_SECRETS_MIN_SEQ=1
    fi
  fi
}

main() {
  local mod="" attempt=0 status_file="/run/elektrine-uki-mount.status" secret_rc=0
  local cmdline_node_bootstrap=0
  local cmdline_file="${UKI_CMDLINE_FILE:-/proc/cmdline}"
  resolve_cmdline_policy
  if [[ -r "$cmdline_file" ]] && grep -qE '(^|[[:space:]])elektrine\.bootstrap_nonce=' "$cmdline_file" 2>/dev/null; then
    cmdline_node_bootstrap=1
  fi

  local -a base_mods=(virtio_pci virtio_blk virtio_scsi sd_mod ahci nvme scsi_mod virtio_net e1000 e1000e wireguard)
  for mod in "${base_mods[@]}"; do
    modprobe -q "$mod" 2>/dev/null || true
  done
  udevadm trigger --type=subsystems --action=add 2>/dev/null || true
  udevadm trigger --type=devices --action=add 2>/dev/null || true
  udevadm settle --timeout=15 2>/dev/null || true

  # Unmount (or remount read-only) persistent/debugging pseudo-filesystems that
  # systemd's early C mount table may mount rw at PID 1 init so zero-log
  # runtime invariants (no writable pstore/debugfs/tracefs/efivarfs) hold.
  if [[ -z "${ELEKTRINE_RAM_ROOT:-}" ]]; then
    local _pseudo_mp=""
    for _pseudo_mp in \
      /sys/kernel/debug/tracing \
      /sys/kernel/tracing \
      /sys/kernel/debug \
      /sys/fs/pstore \
      /sys/firmware/efi/efivars; do
      if mountpoint -q "$_pseudo_mp" 2>/dev/null; then
        umount "$_pseudo_mp" 2>/dev/null || mount -o remount,ro "$_pseudo_mp" 2>/dev/null || true
      fi
    done
  fi

  # Ensure /dev/sev-guest is group-owned by elektrine (GID 10001) before
  # shell-isolated daemons (elektrine-edge, kt-witness) start.
  if [[ -z "${ELEKTRINE_RAM_ROOT:-}" && -c "$SEV_GUEST_DEV" ]] && getent group 10001 >/dev/null 2>&1; then
    chgrp 10001 "$SEV_GUEST_DEV" 2>/dev/null || true
    chmod 0660 "$SEV_GUEST_DEV" 2>/dev/null || true
  fi

  resolve_cmdline_min_seqs

  local max_attempts=15
  if [[ "$cmdline_node_bootstrap" -eq 1 ]]; then
    # Dedicated nodes bootstrap secrets from the measured cmdline nonce, but may
    # still attach an ELKRAW01 raw NVMe volume for sealed node-apps/KT state.
    max_attempts=3
  fi
  for attempt in $(seq 1 "$max_attempts"); do
    if discover_raw_vault_device; then
      break
    fi
    if [[ "$attempt" -lt "$max_attempts" ]]; then
      sleep 1
      udevadm settle --timeout=2 2>/dev/null || true
    fi
  done

  : > "$status_file"
  chmod 0644 "$status_file"
  printf 'forbid_ext4_data=true\n' >> "$status_file"

  # Pre-stage sanitized raw network units and node_id from ELKMTA01.
  if [[ -n "$RAW_VAULT_DEV" && -x "$UKI_SEAL_BIN" ]]; then
    local pre_raw_node_id=""
    pre_raw_node_id="$("$UKI_SEAL_BIN" raw-meta-get --device "$RAW_VAULT_DEV" --out-network-dir "$SYSTEMD_NET_OUT_DIR" 2>/dev/null | head -n1 | tr -d '\r\n' || true)"
    if [[ -n "$pre_raw_node_id" && -z "${UKI_BOOTSTRAP_NODE_ID:-}" ]]; then
      UKI_BOOTSTRAP_NODE_ID="$pre_raw_node_id"
    fi
  fi

  if [[ -n "$RAW_VAULT_DEV" && "$cmdline_node_bootstrap" -eq 1 ]]; then
    echo "elektrine-uki-mount-data: dedicated node cmdline bootstrap using raw ELKRAW01 state device ${RAW_VAULT_DEV} (zero ext4 kernel mount)"
    printf 'raw_vault_dev=%s\n' "$RAW_VAULT_DEV" >> "$status_file"
    printf 'storage_mode=cmdline-ram-only-with-raw-vault\n' >> "$status_file"
    if is_sev_guest_present; then
      if ! restore_raw_state_slots "$status_file"; then
        secret_rc=1
      fi
    else
      echo "elektrine-uki-mount-data: ERROR raw vault present on ${RAW_VAULT_DEV} but ${SEV_GUEST_DEV} is unavailable" >&2
      printf 'node_apps_state=REFUSED_NO_SEV_GUEST\n' >> "$status_file"
      secret_rc=1
    fi
  elif [[ -n "$RAW_VAULT_DEV" ]]; then
    echo "elektrine-uki-mount-data: using raw ELKRAW01 vault device ${RAW_VAULT_DEV} (zero ext4 kernel mount)"
    if ! load_from_raw_vault_device "$status_file"; then
      secret_rc=1
    fi
  else
    # Enforce anti-rollback min-seq floors across ALL UKI profiles (mx, edge, maid, node)
    # whenever no ELKRAW01 raw vault device is present so detaching/wiping the NVMe disk
    # cannot silently downgrade into RAM-only bootstrap with empty state.
    local missing_raw_rollback=0
    if [[ -n "${UKI_NODE_APPS_MIN_SEQ:-}" && "${UKI_NODE_APPS_MIN_SEQ}" =~ ^[0-9]+$ && "${UKI_NODE_APPS_MIN_SEQ}" -gt 0 ]]; then
      echo "elektrine-uki-mount-data: ERROR elektrine.node_apps_min_seq=${UKI_NODE_APPS_MIN_SEQ} requested but no ELKRAW01 raw vault device was found (possible NVMe detach/wipe rollback)" >&2
      printf 'node_apps_state=MISSING_RAW_VAULT_REJECTED\n' >> "$status_file"
      missing_raw_rollback=1
    fi
    if [[ -n "${UKI_KT_WITNESS_MIN_SEQ:-}" && "${UKI_KT_WITNESS_MIN_SEQ}" =~ ^[0-9]+$ && "${UKI_KT_WITNESS_MIN_SEQ}" -gt 0 ]]; then
      echo "elektrine-uki-mount-data: ERROR elektrine.kt_witness_min_seq=${UKI_KT_WITNESS_MIN_SEQ} requested but no ELKRAW01 raw vault device was found (possible NVMe detach/wipe rollback)" >&2
      printf 'kt_witness_state=MISSING_RAW_VAULT_REJECTED\n' >> "$status_file"
      missing_raw_rollback=1
    fi
    if [[ -n "${UKI_SECRETS_MIN_SEQ:-}" && "${UKI_SECRETS_MIN_SEQ}" =~ ^[0-9]+$ && "${UKI_SECRETS_MIN_SEQ}" -gt 0 ]]; then
      echo "elektrine-uki-mount-data: ERROR elektrine.secrets_min_seq=${UKI_SECRETS_MIN_SEQ} requested but no ELKRAW01 raw vault device was found (possible NVMe detach/wipe rollback)" >&2
      printf 'secrets_vault=MISSING_RAW_VAULT_REJECTED\n' >> "$status_file"
      missing_raw_rollback=1
    fi
    if [[ -n "${UKI_MONARCH_STATE_MIN_SEQ:-}" && "${UKI_MONARCH_STATE_MIN_SEQ}" =~ ^[0-9]+$ && "${UKI_MONARCH_STATE_MIN_SEQ}" -gt 0 ]]; then
      echo "elektrine-uki-mount-data: ERROR elektrine.monarch_state_min_seq=${UKI_MONARCH_STATE_MIN_SEQ} requested but no ELKRAW01 raw vault device was found (possible NVMe detach/wipe rollback)" >&2
      printf 'monarch_state=MISSING_RAW_VAULT_REJECTED\n' >> "$status_file"
      missing_raw_rollback=1
    fi

    if [[ "$missing_raw_rollback" -eq 1 ]]; then
      secret_rc=1
    elif [[ "$cmdline_node_bootstrap" -eq 1 ]]; then
      local cmdline_raw_inited=0
      if [[ -r "$cmdline_file" ]] \
        && grep -qE '(^|[[:space:]])elektrine\.init_raw_vault=1([[:space:]]|$)' "$cmdline_file" 2>/dev/null \
        && is_sev_guest_present \
        && [[ -x "$UKI_SEAL_BIN" ]]; then
        local init_dev=""
        init_dev="$(find_raw_vault_init_device || true)"
        if [[ -n "$init_dev" ]]; then
          echo "elektrine-uki-mount-data: initializing ELKRAW01 raw vault on ${init_dev} for dedicated node"
          if "$UKI_SEAL_BIN" raw-init --device "$init_dev" --force >/dev/null 2>&1; then
            local init_node_id=""
            init_node_id="$(resolve_bootstrap_node_id 2>/dev/null || true)"
            if [[ -n "$init_node_id" ]]; then
              "$UKI_SEAL_BIN" raw-meta-set --device "$init_dev" --node-id "$init_node_id" >/dev/null 2>&1 || true
            fi
            RAW_VAULT_DEV="$init_dev"
            printf 'raw_vault_dev=%s\n' "$init_dev" >> "$status_file"
            printf 'storage_mode=cmdline-ram-only-with-raw-vault\n' >> "$status_file"
            printf 'raw_vault_initialized=true\n' >> "$status_file"
            cmdline_raw_inited=1
          else
            echo "elektrine-uki-mount-data: WARN failed to initialize ELKRAW01 on ${init_dev}; continuing RAM-only" >&2
          fi
        fi
      fi
      if [[ "$cmdline_raw_inited" -eq 0 ]]; then
        printf 'storage_mode=cmdline-ram-only\n' >> "$status_file"
        echo "elektrine-uki-mount-data: dedicated node cmdline bootstrap (RAM-only)"
      fi
    elif is_sev_guest_present; then
      printf 'storage_mode=ram-only-no-disk\n' >> "$status_file"
      if ! run_ram_only_attested_bootstrap "$status_file"; then
        secret_rc=1
      fi
    else
      echo "elektrine-uki-mount-data: ERROR no ELKRAW01 raw vault found and ${SEV_GUEST_DEV} is unavailable" >&2
      printf 'secrets_vault=REFUSED_NO_SEV_GUEST\n' >> "$status_file"
      secret_rc=1
    fi
  fi

  shopt -s nullglob
  local -a imported_nets=("${SYSTEMD_NET_OUT_DIR}"/10-elektrine-disk-*.network)
  shopt -u nullglob

  if [[ "${#imported_nets[@]}" -gt 0 ]]; then
    local net_file="" summary=""
    for net_file in "${imported_nets[@]}"; do
      summary="$(grep -E '^(Address|Gateway|DHCP)=' "$net_file" 2>/dev/null | tr '\n' ' ' || true)"
      echo "elektrine-uki-mount-data: imported $(basename "$net_file") (${summary% })"
      printf 'network=%s (%s)\n' "$(basename "$net_file")" "${summary% }" >> "$status_file"
    done
  else
    printf 'network=99-elektrine-dhcp.network (fallback)\n' >> "$status_file"
  fi

  # Immediately wipe Half 2 from tmpfs once vault unseal has finished so only
  # the RAM-only ephemeral heartbeat key remains during runtime.
  scrub_monarch_unseal_half

  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-networkd.service 2>/dev/null; then
    networkctl reload || true
  fi

  return "$secret_rc"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
