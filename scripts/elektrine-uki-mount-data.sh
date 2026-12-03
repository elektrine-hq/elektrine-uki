#!/usr/bin/env bash
# Copies operator-managed non-executable config and TLS/DKIM/NetBird/witness state
# from a read-only, noexec disk partition into the measured RAM rootfs at boot.
set -euo pipefail

MOUNT_DIR="${ELEKTRINE_DATA_MOUNT:-/run/elektrine-data}"
MOUNTED_BY_US=0
MOUNTED_DEV=""

cleanup() {
  if [[ "$MOUNTED_BY_US" -eq 1 ]] && mountpoint -q "$MOUNT_DIR" 2>/dev/null; then
    umount "$MOUNT_DIR" || true
  fi
}
trap cleanup EXIT

has_elektrine_markers() {
  local root="$1"
  [[ -f "${root}/etc/elektrine-maid-agent.env" ]] && return 0
  [[ -f "${root}/opt/elektrine-mta/mta.env" ]] && return 0
  [[ -f "${root}/opt/elektrine-monarch/monarch.env" ]] && return 0
  [[ -f "${root}/etc/elektrine-kt-witness.env" ]] && return 0
  return 1
}

mount_ro() {
  local dev="$1" target="$2"
  mount -o ro,noload,noexec,nosuid,nodev "$dev" "$target" 2>/dev/null \
    || mount -o ro,noexec,nosuid,nodev "$dev" "$target" 2>/dev/null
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
    if mount -o ro,noexec,nosuid,nodev "$dev" "$cidata_mnt" 2>/dev/null; then
      /usr/local/libexec/elektrine-uki-import-network "$cidata_mnt" /etc/systemd/network || true
      umount "$cidata_mnt" 2>/dev/null || true
      shopt -s nullglob
      local -a found=(/etc/systemd/network/10-elektrine-disk-*.network)
      shopt -u nullglob
      if [[ "${#found[@]}" -gt 0 ]]; then
        echo "elektrine-uki-mount-data: imported network from ${dev} (cidata)"
        break
      fi
    fi
  done
  rmdir "$cidata_mnt" 2>/dev/null || true
}

# Pin control-plane / webhook URLs strictly to elektrine.com (HTTPS) or NetBird CGNAT (100.64.0.0/10).
is_allowed_elektrine_url() {
  local raw="$1"
  local dq_re='^"(.*)"$'
  local sq_re="^'(.*)'$"
  local elektrine_re='^https://(api\.)?elektrine\.com(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?#@!+,;=%-]*)?$'
  local octet='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
  local netbird_re="^https?://100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\.${octet}\\.${octet}(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?#@!+,;=%-]*)?$"
  # Strip optional matching surrounding single or double quotes before validating.
  if [[ "$raw" =~ $dq_re ]]; then
    raw="${BASH_REMATCH[1]}"
  elif [[ "$raw" =~ $sq_re ]]; then
    raw="${BASH_REMATCH[1]}"
  fi
  [[ "$raw" =~ $elektrine_re ]] && return 0
  [[ "$raw" =~ $netbird_re ]] && return 0
  return 1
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

    # KT_WITNESS_LOGS uses `origin|base64_pubkey` entries separated by `;` (read directly
    # by systemd EnvironmentFile=, never a shell). Validate its exact grammar before the
    # generic metacharacter check.
    if [[ "$key" == "KT_WITNESS_LOGS" ]]; then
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

    # Reject shell command substitution / chaining / redirection metacharacters.
    if [[ "$val" == *'$'* || "$val" == *'`'* || "$val" == *';'* || "$val" == *'|'* || "$val" == *'&'* || "$val" == *'<'* || "$val" == *'>'* || "$val" == *'\'* ]]; then
      continue
    fi

    # Pin network endpoint URLs so an unmeasured disk cannot redirect traffic to an attacker host.
    case "$key" in
      CONTROL_PLANE_URL|PHOENIX_BASE_URL|MTA_WEBHOOK_URL)
        is_allowed_elektrine_url "$val" || continue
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

MTA_ENV_ALLOW_RE='^(PHOENIX_BASE_URL|MTA_WEBHOOK_URL|PHOENIX_API_KEY|MTA_INBOUND_API_KEY|MTA_HTTP_API_KEY|MTA_OUTBOUND_API_KEY|MTA_API_KEY|ELEKTRINE_OUTBOUND_API_KEY|ELEKTRINE_HTTP_API_LISTEN|ELEKTRINE_BIND_IPV4|ELEKTRINE_BIND_IPV6|ELEKTRINE_MX_HOSTNAME|ELEKTRINE_MX_ROLE|ELEKTRINE_MX_COUNTRY|ELEKTRINE_PRIMARY_DOMAIN|ELEKTRINE_PRIMARY_DOMAINS|LOCAL_DOMAINS|ELEKTRINE_FRANKING_KEY|ELEKTRINE_KT_VERIFY_PUBKEY_HEX|ELEKTRINE_REQUIRE_STARTTLS_PORT25|ELEKTRINE_SUBMISSION_LISTEN_587|ELEKTRINE_SMTPS_LISTEN_465|ELEKTRINE_HTTP_REQUIRE_HMAC|ELEKTRINE_HTTP_SEND_DEADLINE_SECS|MTA_IDENTITY_ED25519_SEED_HEX|MTA_SEAL_ED25519_SEED_HEX|MONARCH_ORACLE_API_KEY|MONARCH_ADMIN_API_KEY|MONARCH_ADMIN_ALLOW_NETBIRD_MESH|MONARCH_LISTEN|MONARCH_NODE_ID)$'
MONARCH_ENV_ALLOW_RE='^(MONARCH_ORACLE_API_KEY|MONARCH_ADMIN_API_KEY|MONARCH_LISTEN|MONARCH_NODE_ID|MONARCH_ADMIN_ALLOW_NETBIRD_MESH|ELEKTRINE_HTTP_REQUIRE_HMAC|ELEKTRINE_ORACLE_ONLY|ELEKTRINE_HTTP_API_LISTEN)$'
MAID_AGENT_ENV_ALLOW_RE='^(CONTROL_PLANE_URL|MAID_FLEET_REGISTRATION_KEY|NODE_NAME|NODE_LOCATION|NODE_COUNTRY_CODE|NODE_CITY|PUBLIC_IP|ENDPOINT_HOST|ENDPOINT_PORT|WG_INTERFACE|LISTEN_PORT|EGRESS_INTERFACE|EGRESS_INTERFACE6|MANAGE_INTERFACE|MAID_WG_IPV6_SUPERNET|POLL_INTERVAL|ENABLE_SSE_PUSH|SSE_STREAM_MAX_TIME|ACTIVE_WINDOW|ATTEST_INTERVAL|MAID_PQ_PSK_PORT|MAID_AGENT_MAX_USERS|DNS_FILTERING_RELAY)$'
KT_WITNESS_ENV_ALLOW_RE='^(KT_WITNESS_NAME|KT_WITNESS_LOG_ORIGIN|KT_WITNESS_LOG_PUBKEY|KT_WITNESS_LOGS|KT_WITNESS_PRIVATE_KEY|KT_WITNESS_LISTEN)$'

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
  chown "$owner" "$dest_root"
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
        chown "$owner" "$cur"
        chmod "$dir_mode" "$cur"
      done
    fi
    cp "$src" "$target"
    chown "$owner" "$target"
    chmod "$file_mode" "$target"
  done < <(find -P "$src_root" -xdev -type f ! -type l -print0)
}

main() {
  local mod="" attempt=0 mounted=0 status_file="/run/elektrine-uki-mount.status"
  for mod in virtio_pci virtio_blk virtio_scsi sd_mod ahci nvme scsi_mod ext4 sr_mod cdrom isofs virtio_net e1000 e1000e; do
    modprobe -q "$mod" 2>/dev/null || true
  done
  udevadm trigger --type=subsystems --action=add 2>/dev/null || true
  udevadm trigger --type=devices --action=add 2>/dev/null || true
  udevadm settle --timeout=15 2>/dev/null || true

  for attempt in $(seq 1 15); do
    if mount_data_device; then
      mounted=1
      break
    fi
    sleep 1
    udevadm settle --timeout=2 2>/dev/null || true
  done

  : > "$status_file"
  chmod 0644 "$status_file"

  if [[ "$mounted" -eq 1 ]]; then
    echo "elektrine-uki-mount-data: mounted ${MOUNTED_DEV} (ro)"
    printf 'data_dev=%s\n' "$MOUNTED_DEV" >> "$status_file"

    if [[ -x /usr/local/libexec/elektrine-uki-import-network ]]; then
      /usr/local/libexec/elektrine-uki-import-network "${MOUNT_DIR}" /etc/systemd/network || true
    fi

    sanitize_env_file \
      "${MOUNT_DIR}/etc/elektrine-maid-agent.env" \
      "/etc/elektrine-maid-agent.env" \
      "0600" "root:root" \
      "$MAID_AGENT_ENV_ALLOW_RE"

    sanitize_env_file \
      "${MOUNT_DIR}/etc/elektrine-maid-credentials.env" \
      "/etc/elektrine-maid-credentials.env" \
      "0600" "root:root" \
      '^(SERVER_ID|API_KEY)$'

    sanitize_env_file \
      "${MOUNT_DIR}/opt/elektrine-mta/mta.env" \
      "/opt/elektrine-mta/mta.env" \
      "0600" "root:root" \
      "$MTA_ENV_ALLOW_RE"

    sanitize_env_file \
      "${MOUNT_DIR}/opt/elektrine-monarch/monarch.env" \
      "/opt/elektrine-monarch/monarch.env" \
      "0600" "root:root" \
      "$MONARCH_ENV_ALLOW_RE"

    sanitize_env_file \
      "${MOUNT_DIR}/etc/elektrine-kt-witness.env" \
      "/etc/elektrine-kt-witness.env" \
      "0600" "10001:10001" \
      "$KT_WITNESS_ENV_ALLOW_RE"

    copy_regular_tree "${MOUNT_DIR}/opt/elektrine/certs" "/opt/elektrine/certs" "0644" "root:root" "0755"
    shopt -s nullglob
    local key_file
    for key_file in /opt/elektrine/certs/*.key.pem; do
      chmod 0600 "$key_file"
    done
    shopt -u nullglob

    # Legacy static DKIM keys + live DKIM store (with fallback migration from the old Docker volume).
    copy_regular_tree "${MOUNT_DIR}/opt/elektrine-mta/dkim" "/etc/elektrine/legacy-dkim" "0640" "10001:10001" "0750"
    if [[ -d "${MOUNT_DIR}/var/lib/elektrine/dkim" && ! -L "${MOUNT_DIR}/var/lib/elektrine/dkim" ]]; then
      copy_regular_tree "${MOUNT_DIR}/var/lib/elektrine/dkim" "/var/lib/elektrine/dkim" "0600" "10001:10001" "0750"
    elif [[ -d "${MOUNT_DIR}/var/lib/docker/volumes/elektrine-mta-mx_elektrine_mta_dkim/_data" && ! -L "${MOUNT_DIR}/var/lib/docker/volumes/elektrine-mta-mx_elektrine_mta_dkim/_data" ]]; then
      copy_regular_tree "${MOUNT_DIR}/var/lib/docker/volumes/elektrine-mta-mx_elektrine_mta_dkim/_data" "/var/lib/elektrine/dkim" "0600" "10001:10001" "0750"
    fi

    copy_regular_tree "${MOUNT_DIR}/var/lib/kt-witness" "/var/lib/kt-witness" "0600" "10001:10001" "0750"
    copy_regular_tree "${MOUNT_DIR}/var/lib/netbird" "/var/lib/netbird" "0600" "root:root" "0700"
    copy_regular_tree "${MOUNT_DIR}/etc/netbird" "/etc/netbird" "0644" "root:root" "0755"
  else
    echo "elektrine-uki-mount-data: WARNING no elektrine data partition found after 15 attempts" >&2
    printf 'data_dev=MISSING\n' >> "$status_file"
    lsblk -o NAME,FSTYPE,LABEL 2>/dev/null >&2 || true
  fi

  shopt -s nullglob
  local -a imported_nets=(/etc/systemd/network/10-elektrine-disk-*.network)
  shopt -u nullglob
  if [[ "${#imported_nets[@]}" -eq 0 ]]; then
    import_cidata_network
    shopt -s nullglob
    imported_nets=(/etc/systemd/network/10-elektrine-disk-*.network)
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
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
