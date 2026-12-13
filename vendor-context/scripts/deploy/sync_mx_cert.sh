#!/usr/bin/env bash
# Zero-secret public certificate chain sync for mx.elektrine.com (Bulgaria).
#
# Because acme.sh renews with --reuse-key on elektrine.com, the wildcard private
# key and DANE TLSA 3 1 1 SPKI pin remain unchanged. This script fetches the
# live TLS certificate chain over HTTPS (elektrine.com:443), verifies CA trust,
# SAN, SPKI match against the local private key, and newer notAfter before
# replacing the installed fullchain.pem and restarting mta-inbound.
set -euo pipefail

DOMAIN="${DOMAIN:-${ELEKTRINE_PRIMARY_DOMAIN:-elektrine.com}}"
SOURCE_HOST="${SOURCE_HOST:-${DOMAIN}}"
SOURCE_PORT="${SOURCE_PORT:-443}"
CERT_DIR="${CERT_DIR:-/opt/elektrine/certs}"
CERT_FILE="${CERT_FILE:-${CERT_DIR}/${DOMAIN}.fullchain.pem}"
KEY_FILE="${KEY_FILE:-${CERT_DIR}/${DOMAIN}.key.pem}"
MTA_INBOUND_CONTAINER="${MTA_INBOUND_CONTAINER:-elektrine-mta-mx-mta-inbound-1}"

host_re='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$'
if [[ ! "$DOMAIN" =~ $host_re ]]; then
  echo "error: invalid DOMAIN: $DOMAIN" >&2
  exit 1
fi
if [[ ! "$SOURCE_HOST" =~ $host_re ]]; then
  echo "error: invalid SOURCE_HOST: $SOURCE_HOST" >&2
  exit 1
fi
if [[ ! "$SOURCE_PORT" =~ ^[1-9][0-9]{0,4}$ ]] || (( SOURCE_PORT > 65535 )); then
  echo "error: invalid SOURCE_PORT: $SOURCE_PORT" >&2
  exit 1
fi

log_msg() {
  printf '%s\n' "$*"
  logger -t elektrine-cert-sync "$*" 2>/dev/null || true
}

if [[ ! -r "$KEY_FILE" || -L "$KEY_FILE" ]]; then
  echo "error: missing or symlink local private key: $KEY_FILE" >&2
  exit 1
fi
if [[ -L "$CERT_FILE" ]]; then
  echo "error: refusing symlink CERT_FILE: $CERT_FILE" >&2
  exit 1
fi

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-cert-sync.XXXXXX")"
chmod 700 "$tmpdir"
trap 'rm -rf "$tmpdir"' EXIT

raw_chain="$tmpdir/raw.pem"
sclient_cmd=(
  openssl s_client
  -connect "${SOURCE_HOST}:${SOURCE_PORT}"
  -servername "${SOURCE_HOST}"
  -verify_hostname "${SOURCE_HOST}"
  -verify_return_error
  -showcerts
)
if command -v timeout >/dev/null 2>&1; then
  sclient_cmd=(timeout 20 "${sclient_cmd[@]}")
fi
if ! "${sclient_cmd[@]}" </dev/null 2>/dev/null \
  | awk '/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{p=0}' >"$raw_chain"; then
  echo "error: failed to fetch verified TLS chain from ${SOURCE_HOST}:${SOURCE_PORT}" >&2
  exit 1
fi

cert_count="$(awk -v dir="$tmpdir" '
  /-----BEGIN CERTIFICATE-----/ { idx++; out = sprintf("%s/cert-%02d.pem", dir, idx) }
  idx > 0 { print > out }
  /-----END CERTIFICATE-----/ { close(out) }
  END { print idx + 0 }
' "$raw_chain")"

if [[ "$cert_count" -lt 2 ]]; then
  echo "error: expected fullchain (>=2 certs) from ${SOURCE_HOST}:${SOURCE_PORT}, got ${cert_count}" >&2
  exit 1
fi

leaf="$tmpdir/cert-01.pem"
chain="$tmpdir/chain.pem"
: >"$chain"
for i in $(seq 2 "$cert_count"); do
  cat "$(printf '%s/cert-%02d.pem' "$tmpdir" "$i")" >>"$chain"
done

if ! openssl verify -verify_hostname "${SOURCE_HOST}" -untrusted "$chain" "$leaf" >/dev/null 2>&1; then
  echo "error: fetched certificate chain failed CA/hostname verification" >&2
  exit 1
fi

san_text="$(openssl x509 -in "$leaf" -noout -ext subjectAltName 2>/dev/null || true)"
domain_escaped="${DOMAIN//./\\.}"
if ! grep -Eq "(^|, |[[:space:]])DNS:\\*\\.${domain_escaped}(,|[[:space:]]|$)" <<<"$san_text"; then
  echo "error: fetched leaf cert SAN does not cover DNS:*.${DOMAIN}" >&2
  exit 1
fi

leaf_spki="$(openssl x509 -in "$leaf" -pubkey -noout 2>/dev/null | openssl sha256)"
key_spki="$(openssl pkey -in "$KEY_FILE" -pubout 2>/dev/null | openssl sha256)"
if [[ -z "$leaf_spki" || "$leaf_spki" != "$key_spki" ]]; then
  echo "error: fetched cert SPKI does not match $KEY_FILE (rotate key/TLSA manually if key changed)" >&2
  exit 1
fi

new_end_str="$(openssl x509 -in "$leaf" -noout -enddate | cut -d= -f2-)"
new_end_ts="$(date -u -d "$new_end_str" +%s)"

if [[ -f "$CERT_FILE" ]]; then
  cur_end_str="$(openssl x509 -in "$CERT_FILE" -noout -enddate | cut -d= -f2-)"
  cur_end_ts="$(date -u -d "$cur_end_str" +%s)"
  if [[ "$new_end_ts" -le "$cur_end_ts" ]]; then
    log_msg "mx cert up to date (expires ${cur_end_str})"
    exit 0
  fi
fi

installed_group="root"
if [[ -f "$CERT_FILE" ]]; then
  installed_group="$(stat -c %g "$CERT_FILE" 2>/dev/null || echo root)"
fi

stage_out="$(mktemp "${CERT_DIR}/.fullchain.new.XXXXXX")"
cat "$leaf" "$chain" >"$stage_out"
chmod 0644 "$stage_out"
chown "root:${installed_group}" "$stage_out" 2>/dev/null || true
mv -f "$stage_out" "$CERT_FILE"

if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet elektrine-mta-inbound.service 2>/dev/null; then
  systemctl restart elektrine-mta-inbound.service
  if ! systemctl is-active --quiet elektrine-mta-inbound.service 2>/dev/null; then
    echo "error: elektrine-mta-inbound.service failed to restart after cert sync" >&2
    exit 1
  fi
  log_msg "updated $CERT_FILE (expires ${new_end_str}) and restarted elektrine-mta-inbound.service"
  exit 0
fi

if [[ "$(docker inspect "$MTA_INBOUND_CONTAINER" --format '{{.State.Running}}' 2>/dev/null || true)" == "true" ]]; then
  docker restart "$MTA_INBOUND_CONTAINER" >/dev/null
  if [[ "$(docker inspect "$MTA_INBOUND_CONTAINER" --format '{{.State.Running}}' 2>/dev/null || true)" != "true" ]]; then
    echo "error: $MTA_INBOUND_CONTAINER failed to restart after cert sync" >&2
    exit 1
  fi
fi

log_msg "updated $CERT_FILE (expires ${new_end_str}) and restarted ${MTA_INBOUND_CONTAINER}"
