#!/usr/bin/env bash
# Unseals SEV-SNP hardware-bound secrets (or performs an explicit one-time
# bootstrap seal-and-shred) from a read-only, noexec disk partition into the
# measured RAM rootfs at boot.
set -euo pipefail

MOUNT_DIR="${ELEKTRINE_DATA_MOUNT:-/run/elektrine-data}"
UKI_SEAL_BIN="${UKI_SEAL_BIN:-/usr/local/bin/uki-seal}"
SEV_GUEST_DEV="${SEV_GUEST_DEV:-/dev/sev-guest}"
WG_IMPORT_BIN="${WG_IMPORT_BIN:-/usr/local/libexec/elektrine-uki-import-wireguard}"
WG_KEY_OUT_DIR="${WG_KEY_OUT_DIR:-/run/elektrine-wg}"
SYSTEMD_NET_OUT_DIR="${SYSTEMD_NET_OUT_DIR:-/etc/systemd/network}"
MOUNTED_BY_US=0
MOUNTED_DEV=""
RAW_VAULT_DEV=""
STAGE_DIR=""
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

cleanup() {
  cleanup_attested_bootstrap_net
  if [[ -n "${UNSEAL_DIR:-}" && -d "$UNSEAL_DIR" ]]; then
    rm -rf "$UNSEAL_DIR" || true
  fi
  if [[ -n "${STAGE_DIR:-}" && -d "$STAGE_DIR" ]]; then
    rm -rf "$STAGE_DIR" || true
  fi
  if [[ "$MOUNTED_BY_US" -eq 1 ]] && mountpoint -q "$MOUNT_DIR" 2>/dev/null; then
    umount "$MOUNT_DIR" || true
  fi
}
trap cleanup EXIT

is_sev_guest_present() {
  [[ -c "$SEV_GUEST_DEV" ]]
}

has_elektrine_markers() {
  local root="$1"
  [[ -f "${root}/elektrine-sealed-secrets.bin" ]] && return 0
  [[ -f "${root}/etc/wireguard/wg-mesh.conf" ]] && return 0
  [[ -f "${root}/etc/elektrine-maid-agent.env" ]] && return 0
  [[ -f "${root}/opt/elektrine-mta/mta.env" ]] && return 0
  [[ -f "${root}/opt/elektrine-monarch/monarch.env" ]] && return 0
  [[ -f "${root}/etc/elektrine-kt-witness.env" ]] && return 0
  [[ -f "${root}/etc/elektrine-edge/env" ]] && return 0
  [[ -f "${root}/etc/elektrine-node/node.env" ]] && return 0
  [[ -f "${root}/run/elektrine/node.env" ]] && return 0
  return 1
}

mount_ro() {
  local dev="$1" target="$2"
  mount -t ext4 -o ro,noload,noexec,nosuid,nodev "$dev" "$target" 2>/dev/null \
    || mount -t ext4 -o ro,noexec,nosuid,nodev "$dev" "$target" 2>/dev/null
}

mount_rw() {
  local dev="$1" target="$2"
  mount -t ext4 -o rw,noexec,nosuid,nodev "$dev" "$target"
}

mount_data_device() {
  if mountpoint -q "$MOUNT_DIR" 2>/dev/null; then
    MOUNTED_DEV="${MOUNTED_DEV:-$MOUNT_DIR}"
    return 0
  fi

  if ! mkdir -p "$MOUNT_DIR"; then
    echo "elektrine-uki-mount-data: ERROR failed to create mount dir ${MOUNT_DIR}" >&2
    return 1
  fi

  if [[ -n "${ELEKTRINE_DATA_DEV:-}" && -b "${ELEKTRINE_DATA_DEV}" ]]; then
    if mount_ro "$ELEKTRINE_DATA_DEV" "$MOUNT_DIR"; then
      MOUNTED_BY_US=1
      MOUNTED_DEV="$ELEKTRINE_DATA_DEV"
      return 0
    fi
  fi

  if [[ -b /dev/disk/by-label/elektrine-data ]]; then
    local label_dev=""
    label_dev="$(readlink -f /dev/disk/by-label/elektrine-data)"
    if mount_ro "$label_dev" "$MOUNT_DIR"; then
      MOUNTED_BY_US=1
      MOUNTED_DEV="$label_dev"
      return 0
    fi
  fi

  local -a raw_devs=(
    /dev/vda2 /dev/vda1
    /dev/sda2 /dev/sda1
    /dev/nvme0n1p2 /dev/nvme0n1p1
    /dev/vdb1 /dev/sdb1
  )
  local dev fstype existing seen
  if command -v blkid >/dev/null 2>&1; then
    while IFS= read -r dev; do
      [[ -n "$dev" ]] && raw_devs+=("$dev")
    done < <(blkid -t TYPE=ext4 -o device 2>/dev/null | sort -u)
  fi

  local -a candidates=()
  for dev in "${raw_devs[@]}"; do
    [[ -b "$dev" ]] || continue
    case "$dev" in
      /dev/loop*|/dev/ram*|/dev/dm-verity*|/dev/zram*) continue ;;
    esac
    fstype="$(blkid -o value -s TYPE "$dev" 2>/dev/null || true)"
    [[ "$fstype" == "ext4" ]] || continue
    seen=0
    for existing in ${candidates[@]+"${candidates[@]}"}; do
      if [[ "$existing" == "$dev" ]]; then
        seen=1
        break
      fi
    done
    [[ "$seen" -eq 0 ]] && candidates+=("$dev")
  done

  for dev in ${candidates[@]+"${candidates[@]}"}; do
    if mount_ro "$dev" "$MOUNT_DIR"; then
      if has_elektrine_markers "$MOUNT_DIR"; then
        MOUNTED_BY_US=1
        MOUNTED_DEV="$dev"
        return 0
      fi
      umount "$MOUNT_DIR" || true
    fi
  done

  return 1
}

import_cidata_network() {
  [[ -x /usr/local/libexec/elektrine-uki-import-network ]] || return 0

  local -a iso_devs=()
  if [[ -b /dev/disk/by-label/cidata ]]; then
    iso_devs+=("$(readlink -f /dev/disk/by-label/cidata)")
  fi
  if [[ -b /dev/sr0 ]]; then
    iso_devs+=(/dev/sr0)
  fi

  local cidata_mnt="" dev=""
  cidata_mnt="$(mktemp -d /run/elektrine-cidata.XXXXXX)"
  for dev in ${iso_devs[@]+"${iso_devs[@]}"}; do
    [[ -b "$dev" ]] || continue
    if mount -t iso9660 -o ro,noexec,nosuid,nodev "$dev" "$cidata_mnt" 2>/dev/null; then
      /usr/local/libexec/elektrine-uki-import-network "$cidata_mnt" "$SYSTEMD_NET_OUT_DIR" || true
      umount "$cidata_mnt" 2>/dev/null || true
      shopt -s nullglob
      local -a found=("${SYSTEMD_NET_OUT_DIR}"/10-elektrine-disk-*.network)
      shopt -u nullglob
      if [[ "${#found[@]}" -gt 0 ]]; then
        echo "elektrine-uki-mount-data: imported network from ${dev} (cidata)"
        break
      fi
    fi
  done
  rmdir "$cidata_mnt" 2>/dev/null || true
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
# MONARCH_ADMIN_ALLOW_WG_MESH, KT_WITNESS_LISTEN, MANAGE_INTERFACE,
# EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX, EDGE_PLATFORM_CERT_DIR,
# ELEKTRINE_KT_VERIFY_PUBKEY_HEX) are intentionally EXCLUDED from these
# allowlists because systemd applies EnvironmentFile= AFTER Environment=
# regardless of line order.
MTA_ENV_ALLOW_RE='^(PHOENIX_BASE_URL|MTA_WEBHOOK_URL|PHOENIX_API_KEY|MTA_INBOUND_API_KEY|MTA_HTTP_API_KEY|MTA_OUTBOUND_API_KEY|MTA_API_KEY|ELEKTRINE_OUTBOUND_API_KEY|ELEKTRINE_HTTP_API_LISTEN|ELEKTRINE_BIND_IPV4|ELEKTRINE_BIND_IPV6|ELEKTRINE_MX_HOSTNAME|ELEKTRINE_MX_ROLE|ELEKTRINE_MX_COUNTRY|ELEKTRINE_PRIMARY_DOMAIN|ELEKTRINE_PRIMARY_DOMAINS|LOCAL_DOMAINS|ELEKTRINE_FRANKING_KEY|ELEKTRINE_REQUIRE_STARTTLS_PORT25|ELEKTRINE_SUBMISSION_LISTEN_587|ELEKTRINE_SMTPS_LISTEN_465|ELEKTRINE_HTTP_SEND_DEADLINE_SECS|MTA_SEAL_ED25519_SEED_HEX|KT_WITNESS_ALLOW_CIDRS|SMTP_RATE_EXEMPT_CIDRS)$'
MONARCH_ENV_ALLOW_RE='^(MONARCH_ORACLE_API_KEY|MONARCH_ADMIN_API_KEY|MONARCH_LISTEN|MONARCH_NODE_ID|ELEKTRINE_HTTP_API_LISTEN)$'
MAID_AGENT_ENV_ALLOW_RE='^(CONTROL_PLANE_URL|MAID_FLEET_REGISTRATION_KEY|NODE_NAME|NODE_LOCATION|NODE_COUNTRY_CODE|NODE_CITY|PUBLIC_IP|ENDPOINT_HOST|ENDPOINT_PORT|WG_INTERFACE|LISTEN_PORT|EGRESS_INTERFACE|EGRESS_INTERFACE6|MAID_WG_IPV6_SUPERNET|POLL_INTERVAL|ENABLE_SSE_PUSH|SSE_STREAM_MAX_TIME|ACTIVE_WINDOW|ATTEST_INTERVAL|MAID_PQ_PSK_PORT|MAID_AGENT_MAX_USERS|DNS_FILTERING_RELAY)$'
KT_WITNESS_ENV_ALLOW_RE='^(KT_WITNESS_NAME|KT_WITNESS_LOG_ORIGIN|KT_WITNESS_LOG_PUBKEY|KT_WITNESS_LOGS|KT_WITNESS_PRIVATE_KEY|KT_WITNESS_PEER_FLOOR_URLS|KT_WITNESS_PEER_PUBKEYS|KT_WITNESS_REQUIRE_PEER_FLOOR|KT_WITNESS_MIN_TREE_SIZE|KT_WITNESS_REQUIRE_EXISTING_STATE|KT_WITNESS_ALLOW_CIDRS)$'
EDGE_ENV_ALLOW_RE='^(EDGE_SITE_ID|EDGE_SITE_NAME|EDGE_CONTROL_PLANE_URL|EDGE_ORIGIN_URL|EDGE_OHTTP_GATEWAY_URL|EDGE_SITE_TOKEN|EDGE_SITE_HMAC_SECRET|EDGE_OHTTP_KEY_ID|EDGE_ECH_CONFIG_LIST_B64|EDGE_ECH_PUBLIC_NAME|EDGE_PLATFORM_CERT_MODE|EDGE_PLATFORM_DOMAIN|EDGE_ATOMINE_GATE_ENABLED|EDGE_ATOMINE_DIFFICULTY|EDGE_EXTRA_TLS_DOMAINS|EDGE_MAX_CONNECTIONS|EDGE_STREAM_IDLE_TIMEOUT_SECS|EDGE_CACHE_MAX_BYTES|EDGE_CACHE_ENABLED|EDGE_TCP_FORWARDS|EDGE_TCP_MAX_CONNS_PER_IP|EDGE_TCP_CONNECTS_PER_MIN|EDGE_TCP_IDLE_TIMEOUT_SECS|EDGE_XDP_ENABLED|EDGE_XDP_INTERFACE|EDGE_MASQUE_AUTH_TOKEN|EDGE_MASQUE_ALLOWED_TARGETS)$'
CADDY_ACME_ENV_ALLOW_RE='^(EDGE_CONTROL_PLANE_URL|EDGE_SITE_TOKEN|EDGE_ECH_PUBLIC_NAME)$'
EDGE_INGRESS_ENV_ALLOW_RE='^(INGRESS_GRE_IFACE|INGRESS_LOCAL_PUBLIC_IP|INGRESS_REMOTE_PUBLIC_IP|INGRESS_GRE_MTU|INGRESS_TUNNEL_CIDR|INGRESS_PEER_TUNNEL_IP|INGRESS_LOCAL_TUNNEL_IP)$'
NODE_ENV_ALLOW_RE='^(NODE_PUBLIC_ID|NODE_HOSTNAME|NODE_ROLES|NODE_RSPAMD_ENABLED|NODE_API_KEY|NODE_WEBHOOK_SECRET|ELEKTRINE_API_BASE_URL|NODE_CONTROL_PLANE_URL|NODE_CONTROL_PLANE_HOST|NODE_ROLE_MASK_DIGEST|NODE_CUSTOM_DOMAIN|NODE_PUBLIC_IFACE|NODE_HEARTBEAT_INTERVAL_SECS|NODE_KT_WITNESS_PUBLIC_KEY|NODE_MONARCH_R255_PUBKEY_HEX|NODE_WG_PUBLIC_KEY|NODE_ONION_ADDRESS|EDGE_SITE_TOKEN|EDGE_SITE_HMAC_SECRET|EDGE_OHTTP_GATEWAY_URL|MAID_SERVER_ID|MAID_FLEET_REGISTRATION_KEY|KT_WITNESS_LOG_ORIGIN|KT_WITNESS_LOG_PUBKEY|KT_WITNESS_LOGS|KT_WITNESS_MIN_TREE_SIZE|KT_WITNESS_REQUIRE_EXISTING_STATE|KT_WITNESS_PEER_FLOOR_URLS|KT_WITNESS_PEER_PUBKEYS|KT_WITNESS_REQUIRE_PEER_FLOOR|NODE_APP_RETENTION|NODE_THEME_JSON|ARBLARG_DOMAIN|ARBLARG_RETENTION_HOURS|ARBLARG_PERSISTENT_IDENTITY|ARBLARG_VOICE_RELAY|SOCIAL_PDS_DOMAIN|SOCIAL_PDS_HANDLE|SOCIAL_PDS_HANDLE_DOMAIN|SOCIAL_PDS_CHAR_LIMIT|AP_RELAY_TOKEN|MAIL_BRIDGE_BIND_MODE|MAIL_BRIDGE_LEASE_URL)$'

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
  elif [[ -f "${secret_root}/etc/elektrine-node/node.env" && ! -L "${secret_root}/etc/elektrine-node/node.env" ]]; then
    sanitize_env_file \
      "${secret_root}/etc/elektrine-node/node.env" \
      "${ram_root}/run/elektrine/node.env" \
      "0600" "$owner_root" \
      "$NODE_ENV_ALLOW_RE"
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

stage_plaintext_secrets_for_seal() {
  local src_root="$1"
  local stage_root="$2"
  local rel src dst

  for rel in \
    etc/elektrine-maid-agent.env \
    etc/elektrine-maid-credentials.env \
    etc/elektrine-kt-witness.env \
    etc/elektrine-edge/env \
    etc/elektrine-edge/ingress.env \
    etc/elektrine-node/node.env \
    run/elektrine/node.env \
    etc/wireguard/wg-mesh.conf \
    opt/elektrine-mta/mta.env \
    opt/elektrine-monarch/monarch.env; do
    src="${src_root}/${rel}"
    dst="${stage_root}/${rel}"
    if [[ -f "$src" && ! -L "$src" ]]; then
      mkdir -p "$(dirname "$dst")"
      chmod 0700 "$(dirname "$dst")"
      cp "$src" "$dst"
      chmod 0600 "$dst"
    fi
  done

  copy_regular_tree "${src_root}/opt/elektrine/certs" "${stage_root}/opt/elektrine/certs" "0600" "-" "0700"
  copy_regular_tree "${src_root}/opt/elektrine-mta/dkim" "${stage_root}/opt/elektrine-mta/dkim" "0600" "-" "0700"
  if [[ -d "${src_root}/var/lib/elektrine/dkim" && ! -L "${src_root}/var/lib/elektrine/dkim" ]]; then
    copy_regular_tree "${src_root}/var/lib/elektrine/dkim" "${stage_root}/var/lib/elektrine/dkim" "0600" "-" "0700"
  fi
  copy_regular_tree "${src_root}/var/lib/kt-witness" "${stage_root}/var/lib/kt-witness" "0600" "-" "0700"
}

remount_rw_for_bootstrap() {
  if [[ "$MOUNTED_BY_US" -eq 1 ]]; then
    umount "$MOUNT_DIR"
    mount_rw "$MOUNTED_DEV" "$MOUNT_DIR"
  fi
}

remount_ro_after_bootstrap() {
  if [[ "$MOUNTED_BY_US" -eq 1 ]]; then
    umount "$MOUNT_DIR" 2>/dev/null || true
    mount_ro "$MOUNTED_DEV" "$MOUNT_DIR" || true
  fi
}

resolve_bootstrap_node_id() {
  local raw=""
  if [[ -n "${UKI_BOOTSTRAP_NODE_ID:-}" ]]; then
    raw="$(printf '%s' "$UKI_BOOTSTRAP_NODE_ID" | tr -d '[:space:]')"
  fi
  if [[ -z "$raw" && -f "${MOUNT_DIR}/elektrine-node-id" && ! -L "${MOUNT_DIR}/elektrine-node-id" ]]; then
    raw="$(head -n 1 "${MOUNT_DIR}/elektrine-node-id" 2>/dev/null | tr -d '[:space:]' || true)"
  fi
  if [[ -z "$raw" && -r "${UKI_CMDLINE_FILE:-/proc/cmdline}" ]]; then
    local tok=""
    for tok in $(cat "${UKI_CMDLINE_FILE:-/proc/cmdline}" 2>/dev/null || true); do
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
  if [[ "${UKI_BOOTSTRAP_SKIP_NET:-0}" == "1" ]]; then
    return 0
  fi

  # Apply a strict temporary firewall before bringing up any external interface:
  # allow only loopback, established/related, ICMP/ICMPv6 (NDP/PMTUD), and rate-limited TCP 8449.
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet elektrine_bootstrap_guard 2>/dev/null || true
    if nft -f - <<'NFT'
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
    udp sport 547 udp dport 546 accept
    ip protocol tcp tcp dport 8449 ct state new update @bootstrap_rate_v4 { ip saddr limit rate over 30/minute burst 60 packets } counter drop
    ip6 nexthdr tcp tcp dport 8449 ct state new update @bootstrap_rate_v6 { ip6 saddr limit rate over 30/minute burst 60 packets } counter drop
    tcp dport 8449 accept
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

  if [[ -n "$networkd_bin" ]]; then
    "$networkd_bin" >/dev/null 2>&1 &
    TEMP_NETWORKD_PID="$!"
    local wait_i=0
    for wait_i in $(seq 1 16); do
      if ip -4 -o addr show scope global 2>/dev/null | grep -q 'inet '; then
        return 0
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
                if [[ "$onlink" -eq 1 ]]; then
                  ip route replace default via "$gw" dev "$iface" onlink 2>/dev/null || true
                else
                  ip route replace default via "$gw" dev "$iface" 2>/dev/null || true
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
                if [[ "$onlink" -eq 1 ]]; then
                  ip route replace default via "$gw" dev "$iface" onlink 2>/dev/null || true
                else
                  ip route replace default via "$gw" dev "$iface" 2>/dev/null || true
                fi
              fi
              gw=""
              onlink=0
              route_dest=""
              ;;
          esac
        done < "$netf"
        if [[ -n "$gw" && ( -z "$route_dest" || "$route_dest" == "0.0.0.0/0" || "$route_dest" == "::/0" ) ]]; then
          if [[ "$onlink" -eq 1 ]]; then
            ip route replace default via "$gw" dev "$iface" onlink 2>/dev/null || true
          else
            ip route replace default via "$gw" dev "$iface" 2>/dev/null || true
          fi
        fi
      done
      shopt -u nullglob
    fi
  fi
}

run_attested_ram_bootstrap() {
  local status_file="$1"
  local vault_file="${MOUNT_DIR}/elektrine-sealed-secrets.bin"
  local bootstrap_pubkey="${UKI_BOOTSTRAP_PUBKEY_FILE:-/etc/elektrine/uki-bootstrap-pubkey.ed25519}"

  if [[ "${UKI_ATTESTED_BOOTSTRAP_DISABLE:-0}" == "1" ]]; then
    return 1
  fi
  # Dedicated Compute `node` UKIs bootstrap via kernel cmdline in elektrine-node-bootstrap.service.
  local cmdline_file="${UKI_CMDLINE_FILE:-/proc/cmdline}"
  if [[ -r "$cmdline_file" ]] && grep -qE '(^|[[:space:]])elektrine\.bootstrap_nonce=' "$cmdline_file" 2>/dev/null; then
    return 1
  fi
  if ! is_sev_guest_present || [[ ! -f "$bootstrap_pubkey" || -L "$bootstrap_pubkey" ]]; then
    return 1
  fi

  local node_id=""
  node_id="$(resolve_bootstrap_node_id)"
  echo "elektrine-uki-mount-data: entering hardware-attested RAM bootstrap (node_id=${node_id}, listen=${UKI_BOOTSTRAP_LISTEN:-[::]:8449})"

  UNSEAL_DIR="$(mktemp -d "${TMPDIR:-/run}/elektrine-unseal.XXXXXX")"
  chmod 0700 "$UNSEAL_DIR"

  local ram_vault=""
  ram_vault="$(mktemp "${TMPDIR:-/run}/elektrine-sealed-vault.XXXXXX")"
  chmod 0600 "$ram_vault"

  # Keep elektrine-data strictly read-only for the entire network bootstrap listen window.
  bring_up_attested_bootstrap_network

  if ! "$UKI_SEAL_BIN" bootstrap-listen \
    --node-id "$node_id" \
    --bootstrap-pubkey "$bootstrap_pubkey" \
    --out-vault "$ram_vault" \
    --dest-dir "$UNSEAL_DIR" \
    --listen "${UKI_BOOTSTRAP_LISTEN:-[::]:8449}" \
    --timeout-secs "${UKI_BOOTSTRAP_TIMEOUT_SECS:-300}"; then
    echo "elektrine-uki-mount-data: ERROR hardware-attested RAM bootstrap failed or timed out" >&2
    cleanup_attested_bootstrap_net
    rm -f "$ram_vault" || true
    rm -rf "$UNSEAL_DIR" || true
    UNSEAL_DIR=""
    printf 'secrets_vault=ATTESTED_BOOTSTRAP_FAILED\n' >> "$status_file"
    return 1
  fi

  # Tear down temporary bootstrap listener/firewall before briefly remounting disk rw.
  cleanup_attested_bootstrap_net

  if ! remount_rw_for_bootstrap; then
    echo "elektrine-uki-mount-data: ERROR failed to mount ${MOUNTED_DEV} rw for sealed vault persist" >&2
    rm -f "$ram_vault" || true
    rm -rf "$UNSEAL_DIR" || true
    UNSEAL_DIR=""
    printf 'secrets_vault=ATTESTED_BOOTSTRAP_FAILED\n' >> "$status_file"
    remount_ro_after_bootstrap
    return 1
  fi

  local vault_tmp=""
  vault_tmp="$(mktemp "${MOUNT_DIR}/.elektrine-sealed-secrets.tmp.XXXXXX")"
  if [[ -L "$vault_file" || -d "$vault_file" ]] || ! cp "$ram_vault" "$vault_tmp" || ! chmod 0600 "$vault_tmp" || ! mv -f "$vault_tmp" "$vault_file"; then
    echo "elektrine-uki-mount-data: ERROR failed to persist hardware-sealed vault to ${vault_file}" >&2
    rm -f "$vault_tmp" "$ram_vault" || true
    rm -rf "$UNSEAL_DIR" || true
    UNSEAL_DIR=""
    sync || true
    remount_ro_after_bootstrap
    printf 'secrets_vault=ATTESTED_BOOTSTRAP_FAILED\n' >> "$status_file"
    return 1
  fi
  rm -f "$ram_vault" || true

  # Persist the non-secret node identifier on elektrine-data so future upgrades bind it strictly.
  local canonical_id=""
  canonical_id="$(extract_canonical_node_id_from_dir "$UNSEAL_DIR")"
  if [[ -n "$canonical_id" && ! -L "${MOUNT_DIR}/elektrine-node-id" && ! -d "${MOUNT_DIR}/elektrine-node-id" ]]; then
    local id_tmp=""
    id_tmp="$(mktemp "${MOUNT_DIR}/.elektrine-node-id.tmp.XXXXXX" 2>/dev/null || true)"
    if [[ -n "$id_tmp" ]]; then
      printf '%s\n' "$canonical_id" > "$id_tmp" 2>/dev/null || true
      chmod 0644 "$id_tmp" 2>/dev/null || true
      mv -f "$id_tmp" "${MOUNT_DIR}/elektrine-node-id" 2>/dev/null || rm -f "$id_tmp" || true
    fi
  fi

  # Remove any legacy plaintext secrets if a host was migrated from an older layout.
  "$UKI_SEAL_BIN" shred --root "$MOUNT_DIR" >/dev/null 2>&1 || true

  sync || true
  remount_ro_after_bootstrap

  install_secrets_from_root "$UNSEAL_DIR" "$status_file"
  rm -rf "$UNSEAL_DIR" || true
  UNSEAL_DIR=""
  printf 'secrets_vault=attested-ram-bootstrapped-and-sealed (sev-snp-vcek-policy-measurement)\n' >> "$status_file"
  return 0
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
  rm -rf "$UNSEAL_DIR" || true
  UNSEAL_DIR=""
  printf 'secrets_vault=attested-ram-bootstrapped-ephemeral (zero-disk)\n' >> "$status_file"
  return 0
}

load_secrets_from_mounted_data() {
  local status_file="$1"
  local vault_file="${MOUNT_DIR}/elektrine-sealed-secrets.bin"
  local bootstrap_marker="${MOUNT_DIR}/elektrine-uki-seal-bootstrap"

  if [[ -L "$vault_file" ]]; then
    echo "elektrine-uki-mount-data: ERROR refusing symlink sealed vault at ${vault_file}" >&2
    printf 'secrets_vault=FAILED\n' >> "$status_file"
    return 1
  fi

  # Case 1: Sealed vault present -> verify SEV-SNP hardware and unseal into private RAM.
  if [[ -f "$vault_file" ]]; then
    if ! is_sev_guest_present; then
      echo "elektrine-uki-mount-data: ERROR sealed vault present at ${vault_file} but ${SEV_GUEST_DEV} is unavailable" >&2
      printf 'secrets_vault=FAILED\n' >> "$status_file"
      return 1
    fi

    UNSEAL_DIR="$(mktemp -d "${TMPDIR:-/run}/elektrine-unseal.XXXXXX")"
    chmod 0700 "$UNSEAL_DIR"

    if ! "$UKI_SEAL_BIN" unseal --vault "$vault_file" --dest-dir "$UNSEAL_DIR"; then
      rm -rf "$UNSEAL_DIR" || true
      UNSEAL_DIR=""
      if run_attested_ram_bootstrap "$status_file"; then
        return 0
      fi
      echo "elektrine-uki-mount-data: ERROR failed to unseal ${vault_file}; refusing plaintext fallback" >&2
      printf 'secrets_vault=FAILED\n' >> "$status_file"
      return 1
    fi

    install_secrets_from_root "$UNSEAL_DIR" "$status_file"
    rm -rf "$UNSEAL_DIR" || true
    UNSEAL_DIR=""
    printf 'secrets_vault=sealed (sev-snp-vcek-policy-measurement)\n' >> "$status_file"
    return 0
  fi

  # Case 2: One-time explicit bootstrap seal on SEV-SNP when no vault exists yet.
  if is_sev_guest_present && [[ "${UKI_FORBID_LEGACY_DISK_BOOTSTRAP:-0}" != "1" ]] && [[ -f "$bootstrap_marker" && ! -L "$bootstrap_marker" ]]; then
    STAGE_DIR="$(mktemp -d "${TMPDIR:-/run}/elektrine-seal-stage.XXXXXX")"
    UNSEAL_DIR="$(mktemp -d "${TMPDIR:-/run}/elektrine-unseal.XXXXXX")"
    chmod 0700 "$STAGE_DIR" "$UNSEAL_DIR"

    stage_plaintext_secrets_for_seal "$MOUNT_DIR" "$STAGE_DIR"

    if ! remount_rw_for_bootstrap; then
      echo "elektrine-uki-mount-data: ERROR failed to mount ${MOUNTED_DEV} rw for one-time bootstrap seal" >&2
      printf 'secrets_vault=BOOTSTRAP_FAILED\n' >> "$status_file"
      remount_ro_after_bootstrap
      rm -rf "$STAGE_DIR" "$UNSEAL_DIR" || true
      STAGE_DIR=""
      UNSEAL_DIR=""
      return 1
    fi

    local bootstrap_pubkey="${UKI_BOOTSTRAP_PUBKEY_FILE:-/etc/elektrine/uki-bootstrap-pubkey.ed25519}"
    local bootstrap_manifest="${MOUNT_DIR}/elektrine-uki-bootstrap.sig.json"
    local -a seal_args=(seal --src-dir "$STAGE_DIR" --out "$vault_file")
    local resolved_node_id=""
    resolved_node_id="$(resolve_bootstrap_node_id)"
    if [[ -n "$resolved_node_id" && "$resolved_node_id" != "unassigned" ]]; then
      seal_args+=(--node-id "$resolved_node_id")
    fi
    if [[ -f "$bootstrap_pubkey" && ! -L "$bootstrap_pubkey" ]]; then
      if [[ ! -f "$bootstrap_manifest" || -L "$bootstrap_manifest" ]]; then
        echo "elektrine-uki-mount-data: ERROR UKI requires offline-signed bootstrap manifest at ${bootstrap_manifest}" >&2
        printf 'secrets_vault=BOOTSTRAP_UNSIGNED_REJECTED\n' >> "$status_file"
        remount_ro_after_bootstrap
        rm -rf "$STAGE_DIR" "$UNSEAL_DIR" || true
        STAGE_DIR=""
        UNSEAL_DIR=""
        return 1
      fi
      seal_args+=(--bootstrap-pubkey "$bootstrap_pubkey" --bootstrap-manifest "$bootstrap_manifest")
    fi

    if ! "$UKI_SEAL_BIN" "${seal_args[@]}" \
      || ! "$UKI_SEAL_BIN" unseal --vault "$vault_file" --dest-dir "$UNSEAL_DIR"; then
      echo "elektrine-uki-mount-data: ERROR bootstrap seal or read-back verify failed; preserving plaintext on disk" >&2
      printf 'secrets_vault=BOOTSTRAP_FAILED\n' >> "$status_file"
      remount_ro_after_bootstrap
      rm -rf "$STAGE_DIR" "$UNSEAL_DIR" || true
      STAGE_DIR=""
      UNSEAL_DIR=""
      return 1
    fi

    if ! "$UKI_SEAL_BIN" shred --root "$MOUNT_DIR"; then
      echo "elektrine-uki-mount-data: ERROR sealed vault verified but shredding plaintext secrets failed" >&2
      printf 'secrets_vault=BOOTSTRAP_SHRED_FAILED\n' >> "$status_file"
      sync || true
      remount_ro_after_bootstrap
      rm -rf "$STAGE_DIR" "$UNSEAL_DIR" || true
      STAGE_DIR=""
      UNSEAL_DIR=""
      return 1
    fi

    sync || true
    remount_ro_after_bootstrap

    install_secrets_from_root "$UNSEAL_DIR" "$status_file"
    rm -rf "$STAGE_DIR" "$UNSEAL_DIR" || true
    STAGE_DIR=""
    UNSEAL_DIR=""
    printf 'secrets_vault=bootstrapped-and-sealed (sev-snp-vcek-policy-measurement)\n' >> "$status_file"
    return 0
  fi

  # Case 3: SEV-SNP active without sealed vault or explicit legacy plaintext bootstrap marker.
  # Try hardware-attested RAM bootstrap when baked pubkey is present; otherwise fail closed.
  if is_sev_guest_present; then
    if run_attested_ram_bootstrap "$status_file"; then
      return 0
    fi
    echo "elektrine-uki-mount-data: ERROR refusing unsealed plaintext secrets on SEV-SNP host without ${vault_file}" >&2
    printf 'secrets_vault=REFUSED_UNSEALED_ON_SEV_SNP\n' >> "$status_file"
    return 1
  fi

  # Case 4: Non-SEV-SNP host without hardware /dev/sev-guest -> always fail closed.
  echo "elektrine-uki-mount-data: ERROR refusing plaintext disk secrets without ${SEV_GUEST_DEV} (fail-closed SEV-SNP policy)" >&2
  printf 'secrets_vault=REFUSED_NO_SEV_GUEST\n' >> "$status_file"
  return 1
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

  local tok="" val=""
  for tok in $(cat "$cmdline_file" 2>/dev/null || true); do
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
  if "$UKI_SEAL_BIN" raw-unseal --device "$RAW_VAULT_DEV" --domain caddy-cache --dest-dir "$caddy_stage" --seq-file "$caddy_seq_file" >/dev/null 2>&1 \
    && [[ -d "${caddy_stage}/run/caddy" ]]; then
    install -d -m 0700 "${ram_root}/run/caddy"
    cp -a "${caddy_stage}/run/caddy/." "${ram_root}/run/caddy/"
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

  # Optional raw-slot sovereign node apps state restore (arblarg_node / social_pds).
  local apps_stage=""
  apps_stage="$(mktemp -d "${TMPDIR:-/run}/elektrine-node-apps-unseal.XXXXXX")"
  chmod 0700 "$apps_stage"
  local apps_seq_file="${ram_root}/run/elektrine/node-apps-state.seq"
  local -a apps_unseal_args=(raw-unseal --device "$RAW_VAULT_DEV" --domain node-apps-state --dest-dir "$apps_stage" --seq-file "$apps_seq_file")
  local apps_min_seq_enforced=0
  if [[ -n "${UKI_NODE_APPS_MIN_SEQ:-}" && "${UKI_NODE_APPS_MIN_SEQ}" =~ ^[0-9]+$ && "${UKI_NODE_APPS_MIN_SEQ}" -gt 0 ]]; then
    apps_unseal_args+=(--min-seq "${UKI_NODE_APPS_MIN_SEQ}")
    apps_min_seq_enforced=1
  fi
  if "$UKI_SEAL_BIN" "${apps_unseal_args[@]}" >/dev/null 2>&1 \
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
  local -a secrets_unseal_args=(raw-unseal --device "$RAW_VAULT_DEV" --domain secrets --dest-dir "$UNSEAL_DIR" --seq-file "$secrets_seq_file")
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
    if ! "$UKI_SEAL_BIN" raw-seal --device "$RAW_VAULT_DEV" --domain secrets --src-dir "$UNSEAL_DIR"; then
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
    # Fail closed: scrub already-installed runtime env files so downstream
    # daemons cannot start with wiped state after a state-slot rollback rejection.
    local ram_root="${ELEKTRINE_RAM_ROOT:-}"
    rm -f \
      "${ram_root}/etc/elektrine-kt-witness.env" \
      "${ram_root}/opt/elektrine-mta/mta.env" \
      "${ram_root}/opt/elektrine-monarch/monarch.env" \
      "${ram_root}/etc/elektrine-edge/env" \
      "${ram_root}/run/elektrine/node.env" 2>/dev/null || true
    return 1
  fi
}

restore_sealed_kt_witness_state() {
  local status_file="$1"
  local ram_root="${ELEKTRINE_RAM_ROOT:-}"
  local kt_vault="${MOUNT_DIR}/elektrine-kt-witness-state.bin"

  if [[ ! -f "$kt_vault" || -L "$kt_vault" ]]; then
    return 0
  fi
  if ! is_sev_guest_present || [[ ! -x "$UKI_SEAL_BIN" ]]; then
    return 0
  fi

  local kt_stage=""
  kt_stage="$(mktemp -d "${TMPDIR:-/run}/elektrine-kt-unseal.XXXXXX")"
  chmod 0700 "$kt_stage"
  if "$UKI_SEAL_BIN" unseal --domain kt-witness-state --vault "$kt_vault" --dest-dir "$kt_stage" >/dev/null 2>&1 \
    && [[ -f "${kt_stage}/var/lib/kt-witness/state.json" && ! -L "${kt_stage}/var/lib/kt-witness/state.json" ]]; then
    local dest_dir="${ram_root}/var/lib/kt-witness"
    local dest_file="${dest_dir}/state.json"
    install -d -m 0750 "$dest_dir"
    cp "${kt_stage}/var/lib/kt-witness/state.json" "$dest_file"
    chmod 0600 "$dest_file"
    if [[ -z "$ram_root" ]]; then
      chown 10001:10001 "$dest_dir" "$dest_file" 2>/dev/null || true
    fi
    printf 'kt_witness_state=unsealed\n' >> "$status_file"
  else
    printf 'kt_witness_state=skipped-measurement-changed\n' >> "$status_file"
  fi
  rm -rf "$kt_stage" || true
}

migrate_mounted_ext4_to_raw_vault() {
  local status_file="$1"
  local dev="${MOUNTED_DEV:-}"
  local vault_file="${MOUNT_DIR}/elektrine-sealed-secrets.bin"
  local caddy_vault="${MOUNT_DIR}/elektrine-caddy-cache.bin"
  local kt_vault="${MOUNT_DIR}/elektrine-kt-witness-state.bin"

  if ! is_sev_guest_present || [[ ! -x "$UKI_SEAL_BIN" ]]; then
    return 0
  fi
  if [[ -z "$dev" || ! -b "$dev" ]]; then
    return 0
  fi
  case "$dev" in
    /dev/loop*|/dev/ram*|/dev/dm-verity*|/dev/zram*|/dev/sr*)
      return 0
      ;;
  esac
  if [[ ! -f "$vault_file" || -L "$vault_file" ]]; then
    return 0
  fi

  local dev_bytes=0
  if command -v blockdev >/dev/null 2>&1; then
    dev_bytes="$(blockdev --getsize64 "$dev" 2>/dev/null || echo 0)"
  fi
  if [[ ! "$dev_bytes" =~ ^[0-9]+$ ]] || (( dev_bytes == 0 )); then
    local dev_base="" sectors=0
    dev_base="$(basename "$dev")"
    if [[ -r "/sys/class/block/${dev_base}/size" ]]; then
      sectors="$(cat "/sys/class/block/${dev_base}/size" 2>/dev/null || echo 0)"
      if [[ "$sectors" =~ ^[0-9]+$ ]]; then
        dev_bytes=$(( sectors * 512 ))
      fi
    fi
  fi
  if [[ ! "$dev_bytes" =~ ^[0-9]+$ ]] || (( dev_bytes < 34603008 )); then
    echo "elektrine-uki-mount-data: WARNING skipping ELKRAW01 migration on ${dev} (size=${dev_bytes} < 33 MiB)" >&2
    printf 'raw_migration=skipped-too-small(%s)\n' "$dev_bytes" >> "$status_file"
    return 0
  fi

  local canonical_id=""
  canonical_id="$(resolve_bootstrap_node_id)"
  if [[ "$canonical_id" == "unassigned" ]]; then
    canonical_id=""
  fi

  shopt -s nullglob
  local -a pre_nets=("${SYSTEMD_NET_OUT_DIR}"/10-elektrine-disk-*.network)
  shopt -u nullglob

  local mig_dir=""
  mig_dir="$(mktemp -d "${TMPDIR:-/run}/elektrine-raw-migrate.XXXXXX")"
  chmod 0700 "$mig_dir"
  mkdir -p "${mig_dir}/verify" "${mig_dir}/verify-raw" "${mig_dir}/verify-net" "${mig_dir}/verify-caddy" "${mig_dir}/verify-kt"
  chmod 0700 "${mig_dir}/verify" "${mig_dir}/verify-raw" "${mig_dir}/verify-net" "${mig_dir}/verify-caddy" "${mig_dir}/verify-kt"

  if ! cp "$vault_file" "${mig_dir}/secrets.bin" || ! chmod 0600 "${mig_dir}/secrets.bin"; then
    rm -rf "$mig_dir" || true
    printf 'raw_migration=skipped-copy-failed\n' >> "$status_file"
    return 0
  fi
  local err_msg=""
  if ! err_msg="$("$UKI_SEAL_BIN" unseal --vault "${mig_dir}/secrets.bin" --dest-dir "${mig_dir}/verify" 2>&1 >/dev/null)"; then
    err_msg="$(printf '%s' "$err_msg" | tr '\r\n' ' ' | tr -cd 'A-Za-z0-9._:/ -' | cut -c1-80)"
    echo "elektrine-uki-mount-data: WARNING refusing ELKRAW01 migration; pre-check unseal failed: ${err_msg}" >&2
    rm -rf "$mig_dir" || true
    printf 'raw_migration=skipped-preverify-failed(%s)\n' "${err_msg:-err}" >> "$status_file"
    return 0
  fi
  if [[ -z "$canonical_id" ]]; then
    canonical_id="$(extract_canonical_node_id_from_dir "${mig_dir}/verify")"
  fi

  local have_caddy=0 have_kt=0
  if [[ -f "$caddy_vault" && ! -L "$caddy_vault" ]] && cp "$caddy_vault" "${mig_dir}/caddy.bin" 2>/dev/null; then
    chmod 0600 "${mig_dir}/caddy.bin" || true
    if "$UKI_SEAL_BIN" unseal --domain caddy-cache --vault "${mig_dir}/caddy.bin" --dest-dir "${mig_dir}/verify-caddy" >/dev/null 2>&1; then
      have_caddy=1
    fi
  fi
  if [[ -f "$kt_vault" && ! -L "$kt_vault" ]] && cp "$kt_vault" "${mig_dir}/kt.bin" 2>/dev/null; then
    chmod 0600 "${mig_dir}/kt.bin" || true
    if "$UKI_SEAL_BIN" unseal --domain kt-witness-state --vault "${mig_dir}/kt.bin" --dest-dir "${mig_dir}/verify-kt" >/dev/null 2>&1; then
      have_kt=1
    fi
  fi

  if mountpoint -q "$MOUNT_DIR" 2>/dev/null; then
    sync || true
    if ! err_msg="$(umount "$MOUNT_DIR" 2>&1)"; then
      err_msg="$(printf '%s' "$err_msg" | tr '\r\n' ' ' | tr -cd 'A-Za-z0-9._:/ -' | cut -c1-80)"
      echo "elektrine-uki-mount-data: WARNING skipping ELKRAW01 migration; failed to unmount ${MOUNT_DIR}: ${err_msg}" >&2
      rm -rf "$mig_dir" || true
      printf 'raw_migration=skipped-umount-failed(%s)\n' "${err_msg:-err}" >> "$status_file"
      return 0
    fi
    MOUNTED_BY_US=0
    if command -v udevadm >/dev/null 2>&1; then
      udevadm settle --timeout=5 2>/dev/null || true
    fi
  fi

  echo "elektrine-uki-mount-data: migrating ${dev} from legacy ext4 to ELKRAW01 raw block vault (node_id=${canonical_id:-none}, net_units=${#pre_nets[@]})"
  if ! err_msg="$("$UKI_SEAL_BIN" raw-init --device "$dev" --force 2>&1 >/dev/null)"; then
    err_msg="$(printf '%s' "$err_msg" | tr '\r\n' ' ' | tr -cd 'A-Za-z0-9._:/ -' | cut -c1-80)"
    echo "elektrine-uki-mount-data: ERROR raw-init failed on ${dev}: ${err_msg}" >&2
    rm -rf "$mig_dir" || true
    printf 'raw_migration=FAILED-init(%s)\n' "${err_msg:-err}" >> "$status_file"
    return 0
  fi

  local -a meta_args=(raw-meta-set --device "$dev" --network-dir "$SYSTEMD_NET_OUT_DIR")
  if [[ -n "$canonical_id" ]]; then
    meta_args+=(--node-id "$canonical_id")
  fi
  if ! err_msg="$("$UKI_SEAL_BIN" "${meta_args[@]}" 2>&1 >/dev/null)"; then
    err_msg="$(printf '%s' "$err_msg" | tr '\r\n' ' ' | tr -cd 'A-Za-z0-9._:/ -' | cut -c1-80)"
    echo "elektrine-uki-mount-data: ERROR raw-meta-set failed on ${dev}: ${err_msg}" >&2
    rm -rf "$mig_dir" || true
    printf 'raw_migration=FAILED-meta(%s)\n' "${err_msg:-err}" >> "$status_file"
    return 0
  fi
  if ! err_msg="$("$UKI_SEAL_BIN" raw-seal --device "$dev" --domain secrets --src-dir "${mig_dir}/verify" 2>&1 >/dev/null)"; then
    err_msg="$(printf '%s' "$err_msg" | tr '\r\n' ' ' | tr -cd 'A-Za-z0-9._:/ -' | cut -c1-80)"
    echo "elektrine-uki-mount-data: ERROR raw-seal secrets failed on ${dev}: ${err_msg}" >&2
    rm -rf "$mig_dir" || true
    printf 'raw_migration=FAILED-write(%s)\n' "${err_msg:-err}" >> "$status_file"
    return 0
  fi

  if [[ "$have_caddy" -eq 1 ]]; then
    "$UKI_SEAL_BIN" raw-seal --device "$dev" --domain caddy-cache --src-dir "${mig_dir}/verify-caddy" >/dev/null 2>&1 || true
  fi
  if [[ "$have_kt" -eq 1 ]]; then
    "$UKI_SEAL_BIN" raw-seal --device "$dev" --domain kt-witness-state --src-dir "${mig_dir}/verify-kt" >/dev/null 2>&1 || true
  fi

  if "$UKI_SEAL_BIN" raw-probe --device "$dev" >/dev/null 2>&1 \
    && "$UKI_SEAL_BIN" raw-unseal --device "$dev" --domain secrets --dest-dir "${mig_dir}/verify-raw" >/dev/null 2>&1 \
    && "$UKI_SEAL_BIN" raw-meta-get --device "$dev" --out-network-dir "${mig_dir}/verify-net" >/dev/null 2>&1; then
    shopt -s nullglob
    local -a verified_nets=("${mig_dir}/verify-net"/10-elektrine-disk-*.network)
    shopt -u nullglob
    if [[ "${#pre_nets[@]}" -gt 0 && "${#verified_nets[@]}" -eq 0 ]]; then
      echo "elektrine-uki-mount-data: WARNING ELKRAW01 readback missing network units on ${dev}" >&2
      printf 'raw_migration=WARN-no-net-readback\n' >> "$status_file"
    else
      RAW_VAULT_DEV="$dev"
      echo "elektrine-uki-mount-data: migrated and verified ELKRAW01 raw block vault on ${dev} (net_units=${#verified_nets[@]})"
      printf 'raw_vault_dev=%s\n' "$dev" >> "$status_file"
      printf 'raw_migration=migrated-and-verified\n' >> "$status_file"
    fi
  else
    echo "elektrine-uki-mount-data: ERROR ELKRAW01 readback verification failed on ${dev}" >&2
    printf 'raw_migration=FAILED-verify\n' >> "$status_file"
  fi

  rm -rf "$mig_dir" || true
  return 0
}

resolve_forbid_ext4_policy() {
  local cmdline_file="${UKI_CMDLINE_FILE:-/proc/cmdline}"
  if [[ -r "$cmdline_file" ]]; then
    if grep -qE '(^|[[:space:]])elektrine\.require_smt_disabled=(1|true)([[:space:]]|$)' "$cmdline_file" 2>/dev/null; then
      export UKI_REQUIRE_SMT_DISABLED=1
    fi
  fi
  if [[ "${UKI_FORBID_EXT4_DATA:-0}" == "1" ]]; then
    UKI_FORBID_LEGACY_DISK_BOOTSTRAP=1
    return 0
  fi
  if [[ -r "$cmdline_file" ]]; then
    if grep -qE '(^|[[:space:]])elektrine\.forbid_ext4=(1|true)([[:space:]]|$)' "$cmdline_file" 2>/dev/null; then
      UKI_FORBID_EXT4_DATA=1
      UKI_FORBID_LEGACY_DISK_BOOTSTRAP=1
      return 0
    fi
    if grep -qE '(^|[[:space:]])elektrine\.bootstrap_nonce=' "$cmdline_file" 2>/dev/null; then
      UKI_FORBID_EXT4_DATA=1
      UKI_FORBID_LEGACY_DISK_BOOTSTRAP=1
      return 0
    fi
  fi
  return 1
}

main() {
  local mod="" attempt=0 mounted=0 status_file="/run/elektrine-uki-mount.status" secret_rc=0
  local forbid_ext4=0 cmdline_node_bootstrap=0
  local cmdline_file="${UKI_CMDLINE_FILE:-/proc/cmdline}"
  if resolve_forbid_ext4_policy; then
    forbid_ext4=1
  fi
  if [[ -r "$cmdline_file" ]] && grep -qE '(^|[[:space:]])elektrine\.bootstrap_nonce=' "$cmdline_file" 2>/dev/null; then
    cmdline_node_bootstrap=1
  fi

  local -a base_mods=(virtio_pci virtio_blk virtio_scsi sd_mod ahci nvme scsi_mod virtio_net e1000 e1000e wireguard)
  if [[ "$forbid_ext4" -eq 0 ]]; then
    base_mods+=(ext4 sr_mod cdrom isofs)
  fi
  for mod in "${base_mods[@]}"; do
    modprobe -q "$mod" 2>/dev/null || true
  done
  udevadm trigger --type=subsystems --action=add 2>/dev/null || true
  udevadm trigger --type=devices --action=add 2>/dev/null || true
  udevadm settle --timeout=15 2>/dev/null || true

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
    if [[ "$forbid_ext4" -eq 0 ]] && mount_data_device; then
      mounted=1
      break
    fi
    if [[ "$attempt" -lt "$max_attempts" ]]; then
      sleep 1
      udevadm settle --timeout=2 2>/dev/null || true
    fi
  done

  : > "$status_file"
  chmod 0644 "$status_file"
  if [[ "$forbid_ext4" -eq 1 ]]; then
    printf 'forbid_ext4_data=true\n' >> "$status_file"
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
  elif [[ "$mounted" -eq 1 ]]; then
    echo "elektrine-uki-mount-data: mounted ${MOUNTED_DEV} (ro, legacy-ext4)"
    printf 'data_dev=%s\n' "$MOUNTED_DEV" >> "$status_file"
    printf 'storage_mode=legacy-ext4\n' >> "$status_file"

    if [[ -x /usr/local/libexec/elektrine-uki-import-network ]]; then
      /usr/local/libexec/elektrine-uki-import-network "${MOUNT_DIR}" "$SYSTEMD_NET_OUT_DIR" || true
    fi

    shopt -s nullglob
    local -a pre_nets=("${SYSTEMD_NET_OUT_DIR}"/10-elektrine-disk-*.network)
    shopt -u nullglob
    if [[ "${#pre_nets[@]}" -eq 0 ]]; then
      import_cidata_network
    fi

    if ! load_secrets_from_mounted_data "$status_file"; then
      secret_rc=1
    fi

    # Optional SEV-SNP sealed Caddy ACME cache for edge UKI reboots (skips cleanly on UKI measurement upgrades).
    local caddy_vault="${MOUNT_DIR}/elektrine-caddy-cache.bin"
    if [[ -f "$caddy_vault" && ! -L "$caddy_vault" ]] && is_sev_guest_present && [[ -x "$UKI_SEAL_BIN" ]]; then
      local caddy_stage=""
      caddy_stage="$(mktemp -d /run/elektrine-caddy-unseal.XXXXXX)"
      chmod 0700 "$caddy_stage"
      if "$UKI_SEAL_BIN" unseal --domain caddy-cache --vault "$caddy_vault" --dest-dir "$caddy_stage" >/dev/null 2>&1 \
        && [[ -d "${caddy_stage}/run/caddy" ]]; then
        install -d -m 0700 /run/caddy
        cp -a "${caddy_stage}/run/caddy/." /run/caddy/
        chown -R caddy:caddy /run/caddy 2>/dev/null || true
        printf 'caddy_cache=unsealed\n' >> "$status_file"
      else
        printf 'caddy_cache=skipped-measurement-changed\n' >> "$status_file"
      fi
      rm -rf "$caddy_stage" || true
    fi

    # Optional SEV-SNP sealed KT witness tree-head state (prevents split-view amnesia across UKI reboots).
    restore_sealed_kt_witness_state "$status_file"

    # Optional verified one-time in-guest migration from legacy ext4 to ELKRAW01 raw block storage.
    if [[ "${UKI_MIGRATE_EXT4_TO_RAW:-0}" == "1" && "$secret_rc" -eq 0 ]]; then
      migrate_mounted_ext4_to_raw_vault "$status_file"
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

    if [[ "$missing_raw_rollback" -eq 1 ]]; then
      secret_rc=1
    elif [[ "$cmdline_node_bootstrap" -eq 1 ]]; then
      printf 'storage_mode=cmdline-ram-only\n' >> "$status_file"
      echo "elektrine-uki-mount-data: skipping legacy ext4/isofs disk probe (dedicated node cmdline bootstrap)"
    elif [[ "$forbid_ext4" -eq 1 ]] && is_sev_guest_present; then
      printf 'storage_mode=ram-only-no-disk\n' >> "$status_file"
      if ! run_ram_only_attested_bootstrap "$status_file"; then
        secret_rc=1
      fi
    else
      echo "elektrine-uki-mount-data: WARNING no elektrine data partition found after ${max_attempts} attempts" >&2
      printf 'data_dev=MISSING\n' >> "$status_file"
      lsblk -o NAME,FSTYPE,LABEL 2>/dev/null >&2 || true
    fi
  fi

  shopt -s nullglob
  local -a imported_nets=("${SYSTEMD_NET_OUT_DIR}"/10-elektrine-disk-*.network)
  shopt -u nullglob
  if [[ "${#imported_nets[@]}" -eq 0 && "$forbid_ext4" -eq 0 && -z "$RAW_VAULT_DEV" ]]; then
    import_cidata_network
    shopt -s nullglob
    imported_nets=("${SYSTEMD_NET_OUT_DIR}"/10-elektrine-disk-*.network)
    shopt -u nullglob
  fi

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

  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-networkd.service 2>/dev/null; then
    networkctl reload || true
  fi

  return "$secret_rc"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
