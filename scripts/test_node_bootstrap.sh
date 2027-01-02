#!/usr/bin/env bash
# Pure bash unit tests for deploy/uki/scripts/elektrine-node-bootstrap.sh.
#
# Verifies:
#   1. Role allowlist validation (accepts valid subsets, rejects unknown/empty).
#   2. Bit-for-bit role_mask_digest parity with Elektrine.Compute.Catalog.role_mask_digest/2.
#   3. Strict per-role nftables generation (TCP 22 always blocked; TCP 25 blocked
#      inbound/outbound unless mta_relay is enabled; maid_exit + edge_proxy TCP 443
#      SNI-mux ownership; all-roles union).
#   4. Exact per-role systemd unit selection (including rspamd gating).
#   5. Signed dedicated-node-attest-v1 JSON metadata + SEV-SNP REPORT_DATA binding.
#   6. Sealed node.env fail-closed validation (symlinks, metachars, untrusted URLs,
#      role_mask_digest mismatch).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../../.." && pwd)"
BOOTSTRAP_SH="${SCRIPT_DIR}/elektrine-node-bootstrap.sh"

if [[ -z "${UKI_SEAL_BIN:-}" ]]; then
  for _cand in \
    "${REPO_ROOT}/elektrine-mta/target/debug/uki-seal" \
    "${REPO_ROOT}/elektrine-mta/target/release/uki-seal" \
    /usr/local/bin/uki-seal; do
    if [[ -x "$_cand" ]]; then
      export UKI_SEAL_BIN="$_cand"
      break
    fi
  done
fi

NODE_BOOTSTRAP_LIB_ONLY=1
# shellcheck source=elektrine-node-bootstrap.sh
source "$BOOTSTRAP_SH"

PASS_COUNT=0
FAIL_COUNT=0
ATTESTED_SERVER_PID=""
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-node-bootstrap-test.XXXXXX")"
cleanup() {
  if [[ -n "${ATTESTED_SERVER_PID:-}" ]]; then
    kill "$ATTESTED_SERVER_PID" >/dev/null 2>&1 || true
    wait "$ATTESTED_SERVER_PID" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_ROOT" || true
}
trap cleanup EXIT

pass() {
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "$1"
}

fail() {
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "$1" >&2
}

assert_eq() {
  local expected="$1"
  local actual="$2"
  local label="$3"
  if [[ "$expected" == "$actual" ]]; then
    pass "$label"
  else
    fail "${label} (expected='${expected}', actual='${actual}')"
  fi
}

assert_neq() {
  local unexpected="$1"
  local actual="$2"
  local label="$3"
  if [[ "$unexpected" != "$actual" ]]; then
    pass "$label"
  else
    fail "${label} (unexpectedly equal='${actual}')"
  fi
}

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    pass "$label"
  else
    fail "${label} (missing '${needle}')"
  fi
}

assert_not_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if [[ "$haystack" == *"$needle"* ]]; then
    fail "${label} (unexpectedly matched '${needle}')"
  else
    pass "$label"
  fi
}

assert_fails() {
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    fail "${label} (expected non-zero exit)"
  else
    pass "$label"
  fi
}

# -- 1. Role Validation ------------------------------------------------------

assert_eq "edge_proxy,maid_exit" "$(validate_roles "  MAID_EXIT , edge_proxy , maid_exit ")" \
  "validate_roles normalizes, deduplicates, and sorts valid roles"

assert_eq "edge_proxy,kt_witness,maid_exit,monarch_oracle,mta_relay,ohttp_relay" \
  "$(validate_roles "ohttp_relay,mta_relay,monarch_oracle,kt_witness,maid_exit,edge_proxy")" \
  "validate_roles accepts all 6 allowlisted roles including monarch_oracle"

assert_eq "edge_proxy,kt_witness,maid_exit,mta_relay,ohttp_relay" \
  "$(validate_roles "ohttp_relay,mta_relay,kt_witness,maid_exit,edge_proxy")" \
  "validate_roles accepts original 5 allowlisted roles"

assert_fails "validate_roles rejects unknown role bitcoin_miner" validate_roles "bitcoin_miner"
assert_fails "validate_roles rejects mixed valid + unknown role ssh" validate_roles "maid_exit,ssh"
assert_fails "validate_roles rejects shell injection token" validate_roles 'maid_exit;id'
assert_fails "validate_roles rejects empty role list" validate_roles ""
assert_fails "validate_roles rejects whitespace-only role list" validate_roles " ,  , "

# -- 2. role_mask_digest Bit-for-Bit Parity ----------------------------------

expected_combo_false="$(printf '%s' 'elektrine-node-roles-v1:edge_proxy,maid_exit:rspamd=false' | _sha256_hex_stdin)"
actual_combo_a="$(compute_role_mask_digest "edge_proxy,maid_exit,edge_proxy" "false")"
actual_combo_b="$(compute_role_mask_digest "  MAID_EXIT , edge_proxy " "0")"
actual_combo_true="$(compute_role_mask_digest "maid_exit,edge_proxy" "true")"
actual_combo_one="$(compute_role_mask_digest "maid_exit,edge_proxy" "1")"
actual_combo_on="$(compute_role_mask_digest "maid_exit,edge_proxy" "on")"

assert_eq "$expected_combo_false" "$actual_combo_a" \
  "compute_role_mask_digest matches canonical SHA-256 formula"
assert_eq "$actual_combo_a" "$actual_combo_b" \
  "compute_role_mask_digest is order-independent and deduplicates"
assert_neq "$actual_combo_a" "$actual_combo_true" \
  "compute_role_mask_digest binds rspamd_enabled flag"
assert_eq "$actual_combo_true" "$actual_combo_one" \
  "compute_role_mask_digest treats '1' as rspamd=true (matching Catalog.truthy?/1)"
assert_eq "$actual_combo_true" "$actual_combo_on" \
  "compute_role_mask_digest treats 'on' as rspamd=true (matching Catalog.truthy?/1)"

expected_mta_true="$(printf '%s' 'elektrine-node-roles-v1:mta_relay:rspamd=true' | _sha256_hex_stdin)"
assert_eq "$expected_mta_true" "$(compute_role_mask_digest "mta_relay" "true")" \
  "compute_role_mask_digest matches mta_relay + rspamd=true"

# Cross-check directly against Elixir's Elektrine.Compute.Catalog.role_mask_digest/2 when Elixir is installed.
if command -v elixir >/dev/null 2>&1 && [[ -f "${REPO_ROOT}/apps/elektrine/lib/elektrine/compute/catalog.ex" ]]; then
  while IFS='|' read -r roles_csv rspamd_flag elixir_digest; do
    [[ -z "$elixir_digest" ]] && continue
    bash_digest="$(compute_role_mask_digest "$roles_csv" "$rspamd_flag")"
    assert_eq "$elixir_digest" "$bash_digest" \
      "Elixir Catalog.role_mask_digest parity (${roles_csv}; rspamd=${rspamd_flag})"
  done < <(
    elixir -e '
      defmodule Elektrine.Compute.ServuryClient do
        def configured?(_), do: false
        def list_locations(_), do: {:ok, []}
      end
      Code.require_file("apps/elektrine/lib/elektrine/compute/catalog.ex", System.argv() |> hd())
      cases = [
        {["maid_exit"], false},
        {["edge_proxy", "maid_exit", "edge_proxy"], false},
        {["maid_exit", "edge_proxy"], true},
        {["mta_relay"], false},
        {["mta_relay"], true},
        {["mta_relay"], "1"},
        {["mta_relay"], "on"},
        {["kt_witness", "ohttp_relay"], false},
        {["ohttp_relay", "kt_witness", "edge_proxy", "mta_relay", "maid_exit"], true}
      ]
      for {roles, rspamd} <- cases do
        digest = Elektrine.Compute.Catalog.role_mask_digest(roles, rspamd)
        IO.puts("#{Enum.join(roles, ",")}|#{rspamd}|#{digest}")
      end
    ' "$REPO_ROOT"
  )
fi

# -- 3. Per-Role nftables Generation -----------------------------------------

assert_fails "render_nftables_rules rejects unknown role" render_nftables_rules "maid_exit,rogue_role"
assert_fails "render_nftables_rules rejects bad iface" render_nftables_rules "maid_exit" "eth0;drop"

# 3a. maid_exit alone: UDP 51820; TCP 22, 25, and unused TCP 443 closed
nft_maid="$(render_nftables_rules "maid_exit")"
assert_contains "$nft_maid" "type filter hook input priority 0; policy drop;" "maid_exit input defaults to drop"
assert_contains "$nft_maid" "tcp dport 22 counter drop" "maid_exit blocks TCP 22"
assert_contains "$nft_maid" "tcp dport 25 counter drop" "maid_exit blocks TCP 25"
assert_not_contains "$nft_maid" 'tcp dport { 443 }' "maid_exit alone does not open unused TCP 443"
assert_contains "$nft_maid" 'iifname "eth0" udp dport { 51820 } accept' "maid_exit opens UDP 51820"
assert_contains "$nft_maid" 'iifname "wg*" udp dport 53 accept' "maid_exit allows wg* DNS filtering UDP 53"
assert_contains "$nft_maid" 'iifname "wg*" tcp dport { 53, 51821 } accept' "maid_exit allows wg* DNS TCP 53 and PQ PSK 51821"
assert_not_contains "$nft_maid" "tcp dport { 25" "maid_exit never accepts TCP 25"
assert_not_contains "$nft_maid" "8443" "maid_exit does not open TCP 8443"
assert_not_contains "$nft_maid" "udp dport { 443" "maid_exit alone does not open UDP 443"

# 3b. maid_exit + edge_proxy: edge_proxy owns TCP 443 (SNI-mux), plus TCP 80, UDP 443 & 51820; TCP 25 closed
nft_combo="$(render_nftables_rules "maid_exit,edge_proxy")"
assert_contains "$nft_combo" 'iifname "eth0" tcp dport { 80, 443 } accept' "maid_exit+edge_proxy opens TCP 80, 443 without duplicate 443"
assert_contains "$nft_combo" 'iifname "eth0" udp dport { 443, 51820 } accept' "maid_exit+edge_proxy opens UDP 443, 51820"
assert_contains "$nft_combo" "elektrine-edge owns TCP 443 (SNI-muxes VLESS)" "maid_exit+edge_proxy documents Edge SNI-mux ownership"
assert_contains "$nft_combo" "tcp dport 25 counter drop" "maid_exit+edge_proxy blocks TCP 25"
assert_contains "$nft_combo" "tcp dport 22 counter drop" "maid_exit+edge_proxy blocks TCP 22"

# 3c. mta_relay ON: opens TCP 25, 8443 inbound & 25, 465, 587 outbound + loopback 127.0.0.1 admin socket; TCP 22 & forwarded TCP 25 still closed
nft_mta="$(render_nftables_rules "mta_relay")"
assert_contains "$nft_mta" "tcp dport 22 counter drop" "mta_relay still blocks TCP 22"
assert_contains "$nft_mta" 'iifname "eth0" tcp dport { 25, 8443 } accept' "mta_relay opens inbound TCP 25, 8443"
assert_contains "$nft_mta" "tcp dport { 25, 465, 587 } accept" "mta_relay allows outbound TCP 25, 465, 587"
assert_contains "$nft_mta" 'iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1' "mta_relay allows loopback 127.0.0.1 admin socket"
assert_contains "$nft_mta" "tcp dport 25 counter drop" "mta_relay still blocks forwarded TCP 25 from VPN clients"
assert_contains "$nft_mta" 'oifname != { "lo", "wg-mesh", "wg0" } ip daddr 100.64.0.0/10 counter drop' "mta_relay includes CGNAT leak guard"
assert_not_contains "$nft_mta" "mta_relay disabled: inbound SMTP" "mta_relay does not block inbound TCP 25"
assert_not_contains "$nft_mta" "block ALL outbound SMTP" "mta_relay does not block outbound TCP 25"
assert_not_contains "$nft_mta" "udp dport" "mta_relay opens zero UDP ports"

# 3d. ohttp_relay alone: TCP 80, 443 + UDP 443; TCP 25 closed
nft_ohttp="$(render_nftables_rules "ohttp_relay")"
assert_contains "$nft_ohttp" 'iifname "eth0" tcp dport { 80, 443 } accept' "ohttp_relay opens TCP 80, 443"
assert_contains "$nft_ohttp" 'iifname "eth0" udp dport { 443 } accept' "ohttp_relay opens UDP 443"
assert_contains "$nft_ohttp" "tcp dport 25 counter drop" "ohttp_relay blocks TCP 25"

# 3e. kt_witness alone: ONLY TCP 8443; TCP 25 closed
nft_kt="$(render_nftables_rules "kt_witness")"
assert_contains "$nft_kt" 'iifname "eth0" tcp dport { 8443 } accept' "kt_witness opens only TCP 8443"
assert_not_contains "$nft_kt" "udp dport" "kt_witness opens zero UDP ports"
assert_contains "$nft_kt" "tcp dport 25 counter drop" "kt_witness blocks TCP 25"

# 3f. All 5 roles combined
nft_all="$(render_nftables_rules "maid_exit,mta_relay,edge_proxy,kt_witness,ohttp_relay")"
assert_contains "$nft_all" 'iifname "eth0" tcp dport { 25, 80, 443, 8443 } accept' "all roles merge sorted unique TCP ports"
assert_contains "$nft_all" 'iifname "eth0" udp dport { 443, 51820 } accept' "all roles merge sorted unique UDP ports"
assert_contains "$nft_all" "tcp dport 22 counter drop" "all roles still block TCP 22"

# -- 4. Systemd Role Unit Resolution -----------------------------------------

units_mta_no_rspamd="$(resolve_role_units "mta_relay" "false")"
assert_contains "$units_mta_no_rspamd" "elektrine-mta-outbound.service" "mta_relay enables mta-outbound"
assert_contains "$units_mta_no_rspamd" "elektrine-mta-inbound.service" "mta_relay enables mta-inbound"
assert_contains "$units_mta_no_rspamd" "elektrine-seal-mta-state.timer" "mta_relay enables sealed mta-state timer"
assert_contains "$units_mta_no_rspamd" "elektrine-node-control-tls.service" "mta_relay enables isolated control TLS wrapper for :8443"
assert_not_contains "$units_mta_no_rspamd" "caddy.service" "mta_relay alone does not start public edge caddy.service"
assert_not_contains "$units_mta_no_rspamd" "elektrine-rspamd.service" "mta_relay with rspamd=false does not start rspamd"
assert_not_contains "$units_mta_no_rspamd" "elektrine-maid-agent.service" "mta_relay does not start maid-node"

units_kt="$(resolve_role_units "kt_witness" "false")"
assert_contains "$units_kt" "elektrine-kt-witness.service" "kt_witness enables elektrine-kt-witness"
assert_contains "$units_kt" "elektrine-seal-kt-witness-state.timer" "kt_witness enables sealed state timer"
assert_contains "$units_kt" "elektrine-node-control-tls.service" "kt_witness enables isolated control TLS wrapper for :8443"

units_mta_rspamd="$(resolve_role_units "mta_relay" "true")"
assert_contains "$units_mta_rspamd" "elektrine-mta-inbound.service" "mta_relay with spam filter=true starts mta-inbound"
assert_not_contains "$units_mta_rspamd" "elektrine-rspamd.service" "mta_relay uses builtin mta-filter (never starts legacy rspamd)"

units_maid_rspamd="$(resolve_role_units "maid_exit" "true")"
assert_eq "elektrine-maid-agent.service" "$units_maid_rspamd" \
  "maid_exit with rspamd=true starts only maid-node (never rspamd)"

units_monarch="$(resolve_role_units "monarch_oracle" "false")"
assert_contains "$units_monarch" "elektrine-monarch.service" "monarch_oracle enables elektrine-monarch.service"
assert_contains "$units_monarch" "elektrine-seal-monarch-state.timer" "monarch_oracle enables elektrine-seal-monarch-state.timer"
assert_contains "$units_monarch" "elektrine-node-control-tls.service" "monarch_oracle enables isolated control TLS wrapper"

units_ohttp="$(resolve_role_units "ohttp_relay" "false")"
assert_contains "$units_ohttp" "caddy.service" "ohttp_relay enables public ACME caddy.service"
assert_contains "$units_ohttp" "elektrine-edge.service" "ohttp_relay enables elektrine-edge.service"
assert_not_contains "$units_ohttp" "elektrine-node-control-tls.service" "ohttp_relay alone does not start control :8443 TLS wrapper"
assert_not_contains "$units_monarch" "elektrine-mta-inbound.service" "monarch_oracle alone does not start mta-inbound"

nft_monarch="$(render_nftables_rules "monarch_oracle")"
assert_contains "$nft_monarch" 'iifname "eth0" tcp dport { 8443 } accept' "monarch_oracle opens TCP 8443"
assert_contains "$nft_monarch" "tcp dport 853 accept" "node firewall permits outbound DoT TCP 853"
assert_contains "$nft_monarch" "tcp dport 25 counter drop" "monarch_oracle blocks TCP 25"
assert_contains "$nft_monarch" "tcp dport 22 counter drop" "monarch_oracle blocks TCP 22"

units_dns="$(resolve_role_units "dns_secondary" "false")"
assert_contains "$units_dns" "elektrine-dns-mirror.service" "dns_secondary enables elektrine-dns-mirror.service"
assert_not_contains "$units_dns" "elektrine-mta-inbound.service" "dns_secondary alone does not start mta-inbound"

nft_dns="$(render_nftables_rules "dns_secondary")"
assert_contains "$nft_dns" 'iifname "eth0" tcp dport { 53 } accept' "dns_secondary opens TCP 53"
assert_contains "$nft_dns" 'iifname "eth0" udp dport { 53 } accept' "dns_secondary opens UDP 53"
assert_contains "$nft_dns" "tcp dport 25 counter drop" "dns_secondary blocks TCP 25"

units_entry="$(resolve_role_units "maid_entry" "false")"
assert_contains "$units_entry" "elektrine-maid-agent.service" "maid_entry enables elektrine-maid-agent.service"

nft_entry="$(render_nftables_rules "maid_entry")"
assert_contains "$nft_entry" 'iifname "eth0" udp dport { 51820 } accept' "maid_entry opens UDP 51820"
assert_contains "$nft_entry" 'iifname "wg*" oifname "wgt*" accept' "maid_entry forwards client wg* strictly into wgt* exit trunks"
assert_not_contains "$nft_entry" 'iifname "wg*" oifname "eth0" accept' "maid_entry forbids direct open-web egress out eth0"

units_arblarg="$(resolve_role_units "arblarg_node" "false")"
assert_contains "$units_arblarg" "elektrine-arblarg-node.service" "arblarg_node enables elektrine-arblarg-node.service"
assert_contains "$units_arblarg" "elektrine-seal-node-apps-state.timer" "arblarg_node enables root node-apps-state seal timer"
assert_contains "$units_arblarg" "caddy.service" "arblarg_node enables caddy.service for HTTPS"
nft_arblarg="$(render_nftables_rules "arblarg_node")"
assert_contains "$nft_arblarg" 'iifname "eth0" tcp dport { 80, 443 } accept' "arblarg_node opens HTTP/HTTPS"
assert_not_contains "$nft_arblarg" "3478" "arblarg_node keeps UDP 3478 closed when voice_relay=false"
assert_contains "$nft_arblarg" "tcp dport 25 counter drop" "arblarg_node blocks TCP 25"
nft_arblarg_voice="$(ARBLARG_VOICE_RELAY=true render_nftables_rules "arblarg_node")"
assert_contains "$nft_arblarg_voice" "3478" "arblarg_node opens UDP 3478 when ARBLARG_VOICE_RELAY=true"

units_social="$(resolve_role_units "social_pds" "false")"
assert_contains "$units_social" "elektrine-social-pds.service" "social_pds enables elektrine-social-pds.service"
assert_contains "$units_social" "caddy.service" "social_pds enables caddy.service for HTTPS"

units_ap_relay="$(resolve_role_units "ap_relay" "false")"
assert_contains "$units_ap_relay" "elektrine-ap-relay.service" "ap_relay enables elektrine-ap-relay.service"
assert_contains "$units_ap_relay" "caddy.service" "ap_relay enables caddy.service"

units_bridge="$(resolve_role_units "mail_bridge" "false")"
assert_contains "$units_bridge" "elektrine-mail-bridge.service" "mail_bridge enables elektrine-mail-bridge.service"
assert_not_contains "$units_bridge" "caddy.service" "mail_bridge alone does not start public caddy.service"
nft_bridge="$(render_nftables_rules "mail_bridge")"
assert_not_contains "$nft_bridge" 'iifname "eth0" tcp dport' "mail_bridge alone opens zero public TCP ports"
assert_contains "$nft_bridge" "tcp dport 25 counter drop" "mail_bridge blocks TCP 25"
assert_contains "$nft_bridge" "tcp dport 22 counter drop" "mail_bridge blocks TCP 22"

apps_caddy_dir="${TMP_ROOT}/apps_caddy"
apps_env_dir="${TMP_ROOT}/apps_role_env"
mkdir -p "$apps_caddy_dir" "$apps_env_dir"
(
  NODE_ROLES="ap_relay,arblarg_node,social_pds"
  NODE_PUBLIC_ID="nod_apps01"
  NODE_HOSTNAME="apps01.nodes.elektrine.net"
  NODE_CUSTOM_DOMAIN="guild.example.org"
  NODE_API_KEY="node-secret-apps"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_ROLE_ENV_DIR="$apps_env_dir"
  NODE_CADDY_SNIPPET_DIR="$apps_caddy_dir"
  NODE_RUN_DIR="${TMP_ROOT}/apps_run"
  mkdir -p "$NODE_RUN_DIR"
  configure_role_runtime_env
)
assert_eq "$([[ -f "${apps_caddy_dir}/node-apps.caddy" ]] && echo yes || echo no)" "yes" "arblarg/social/ap_relay writes node-apps.caddy"
apps_caddy_content="$(cat "${apps_caddy_dir}/node-apps.caddy")"
assert_contains "$apps_caddy_content" "https://apps01.nodes.elektrine.net:443, https://guild.example.org:443" "standalone node-apps.caddy binds port 443 for both node hostname and custom domain"
assert_contains "$apps_caddy_content" ":80 {" "standalone node-apps.caddy adds HTTP->HTTPS redirect listener on port 80"
assert_contains "$apps_caddy_content" "/posts/* /activities/*" "node-apps.caddy routes ActivityPub post and activity URLs to social_pds"
assert_contains "$apps_caddy_content" "reverse_proxy 127.0.0.1:18410" "node-apps.caddy routes arblarg_node"
assert_contains "$apps_caddy_content" "path /chat /chat/*" "node-apps.caddy routes /chat to arblarg_node"
assert_contains "$apps_caddy_content" "reverse_proxy 127.0.0.1:18420" "node-apps.caddy routes social_pds"
assert_contains "$apps_caddy_content" "reverse_proxy 127.0.0.1:18430" "node-apps.caddy routes ap_relay"
assert_contains "$apps_caddy_content" "handle /_ap_relay/health {" "node-apps.caddy exposes /_ap_relay/health when ap_relay is co-hosted"
assert_contains "$apps_caddy_content" "rewrite * /health" "node-apps.caddy rewrites /_ap_relay/health to /health for ap_relay"
assert_contains "$apps_caddy_content" "dir https://acme.zerossl.com/v2/DV90" "standalone node-apps.caddy configures ZeroSSL ACME fallback"
assert_contains "$apps_caddy_content" "email acme-nod_apps01@elektrine.com" "standalone node-apps.caddy sets per-node ACME email for ZeroSSL fallback"

# Regression: combining edge_proxy + node apps uses Caddyfile.edge (ECH + global acme_dns),
# omits duplicate NODE_HOSTNAME across snippets, and puts extra custom domains on on_demand.
combo_caddy_dir="${TMP_ROOT}/combo_caddy"
combo_env_dir="${TMP_ROOT}/combo_role_env"
combo_acme_env="${TMP_ROOT}/combo_caddy_acme.env"
mkdir -p "$combo_caddy_dir" "$combo_env_dir"
(
  NODE_ROLES="edge_proxy,ohttp_relay,arblarg_node,social_pds,ap_relay"
  NODE_PUBLIC_ID="nod_combo01"
  NODE_HOSTNAME="combo01.nodes.elektrine.com"
  NODE_CUSTOM_DOMAIN="social.combo.example"
  NODE_API_KEY="node-secret-combo"
  EDGE_SITE_TOKEN="ess_combo_token"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_ROLE_ENV_DIR="$combo_env_dir"
  NODE_CADDY_SNIPPET_DIR="$combo_caddy_dir"
  NODE_CADDY_ACME_ENV="$combo_acme_env"
  NODE_RUN_DIR="${TMP_ROOT}/combo_run"
  mkdir -p "$NODE_RUN_DIR"
  configure_role_runtime_env
)
combo_edge_caddy="$(cat "${combo_caddy_dir}/node-edge.caddy")"
combo_apps_caddy="$(cat "${combo_caddy_dir}/node-apps.caddy")"
combo_acme_content="$(cat "$combo_acme_env")"
combo_edge_env_content="$(cat "${combo_env_dir}/edge.env")"
assert_not_contains "$combo_edge_caddy" "https://combo01.nodes.elektrine.com:18443" "node-edge.caddy omits duplicate NODE_HOSTNAME site block when node apps are enabled"
assert_contains "$combo_edge_caddy" "on_demand" "node-edge.caddy enables on_demand TLS on catch-all :18443"
assert_contains "$combo_acme_content" "NODE_CADDY_CONFIG=/etc/caddy/Caddyfile.edge" "edge_proxy selects Caddyfile.edge with ECH and global acme_dns"
assert_contains "$combo_acme_content" "EDGE_ECH_PUBLIC_NAME=combo01.nodes.elektrine.com" "edge_proxy exports NODE_HOSTNAME as ECH public_name"
assert_contains "$combo_acme_content" "EDGE_ACME_EMAIL=acme-nod_combo01@elektrine.com" "edge_proxy sets unique per-node ACME email"
assert_contains "$combo_edge_env_content" "EDGE_EXTRA_TLS_DOMAINS=combo01.nodes.elektrine.com,social.combo.example" "edge.env permits custom domain for on_demand TLS"
assert_contains "$combo_apps_caddy" "https://combo01.nodes.elektrine.com:18443 {" "node-apps.caddy owns primary NODE_HOSTNAME:18443 block"
assert_contains "$combo_apps_caddy" "https://social.combo.example:18443 {" "node-apps.caddy isolates extra custom domain into separate on_demand block"
assert_contains "$combo_apps_caddy" "on_demand" "node-apps.caddy uses on_demand for extra custom domains so MX domains do not burn ACME rate limits"
assert_contains "$combo_apps_caddy" "path /ohttp /ohttp/* /_edge/*" "node-apps.caddy forwards OHTTP and edge control paths to 127.0.0.1:18082"
assert_contains "$combo_apps_caddy" "path /chat /chat/*" "node-apps.caddy exposes Arblarg UI at /chat alongside social_pds"

# Regression: edge-only node-edge.caddy uses Caddyfile.edge (ECH + global acme_dns) while
# ohttp_relay-only (no edge_proxy) keeps explicit DNS-01 + ZeroSSL fallback blocks.
edge_only_caddy_dir="${TMP_ROOT}/edge_only_caddy"
edge_only_env_dir="${TMP_ROOT}/edge_only_role_env"
edge_only_acme_env="${TMP_ROOT}/edge_only_acme.env"
mkdir -p "$edge_only_caddy_dir" "$edge_only_env_dir"
(
  NODE_ROLES="edge_proxy,ohttp_relay"
  NODE_PUBLIC_ID="nod_edge01"
  NODE_HOSTNAME="edge01.nodes.elektrine.com"
  NODE_API_KEY="node-secret-edge"
  EDGE_SITE_TOKEN="ess_edge_token"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_ROLE_ENV_DIR="$edge_only_env_dir"
  NODE_CADDY_SNIPPET_DIR="$edge_only_caddy_dir"
  NODE_CADDY_ACME_ENV="$edge_only_acme_env"
  NODE_RUN_DIR="${TMP_ROOT}/edge_only_run"
  mkdir -p "$NODE_RUN_DIR"
  configure_role_runtime_env
)
edge_only_caddy="$(cat "${edge_only_caddy_dir}/node-edge.caddy")"
assert_contains "$edge_only_caddy" "https://edge01.nodes.elektrine.com:18443" "edge-only node-edge.caddy defines NODE_HOSTNAME site block"
assert_contains "$(cat "$edge_only_acme_env")" "NODE_CADDY_CONFIG=/etc/caddy/Caddyfile.edge" "edge-only selects Caddyfile.edge for ECH + global acme_dns"

ohttp_only_caddy_dir="${TMP_ROOT}/ohttp_only_caddy"
ohttp_only_env_dir="${TMP_ROOT}/ohttp_only_role_env"
mkdir -p "$ohttp_only_caddy_dir" "$ohttp_only_env_dir"
(
  NODE_ROLES="ohttp_relay"
  NODE_PUBLIC_ID="nod_ohttp01"
  NODE_HOSTNAME="ohttp01.nodes.elektrine.com"
  NODE_API_KEY="node-secret-ohttp"
  EDGE_SITE_TOKEN="ess_ohttp_token"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_ROLE_ENV_DIR="$ohttp_only_env_dir"
  NODE_CADDY_SNIPPET_DIR="$ohttp_only_caddy_dir"
  NODE_RUN_DIR="${TMP_ROOT}/ohttp_only_run"
  mkdir -p "$NODE_RUN_DIR"
  configure_role_runtime_env
)
ohttp_only_caddy="$(cat "${ohttp_only_caddy_dir}/node-edge.caddy")"
assert_contains "$ohttp_only_caddy" "email acme-nod_ohttp01@elektrine.com" "ohttp-only node-edge.caddy uses per-node ACME email"
assert_eq "4" "$(grep -c 'dir https://acme.zerossl.com/v2/DV90' "${ohttp_only_caddy_dir}/node-edge.caddy")" "ohttp-only node-edge.caddy uses ZeroSSL for DNS-01 and HTTP-01 on both blocks"
assert_eq "4" "$(grep -c 'issuer acme' "${ohttp_only_caddy_dir}/node-edge.caddy")" "ohttp-only node-edge.caddy has no non-ZeroSSL ACME issuers"

# -- 5. Signed Attestation Metadata & SEV-SNP REPORT_DATA Binding ------------

att_key="${TMP_ROOT}/attest-ed25519.pem"
rd_file="${TMP_ROOT}/sev-snp-report-data.hex"
fake_proc_clean="${TMP_ROOT}/proc_clean"
mkdir -p "${fake_proc_clean}/4242" "${fake_proc_clean}/net" "${TMP_ROOT}/empty_root" "${TMP_ROOT}/bin"
cat > "${fake_proc_clean}/mounts" <<'EOF'
rootfs / rootfs rw 0 0
tmpfs /.uki tmpfs rw,nosuid,nodev 0 0
/dev/vda1 /boot vfat ro,relatime 0 0
overlay / overlay rw,relatime,lowerdir=/newroot/.uki/ro,upperdir=/newroot/.uki/upper,workdir=/newroot/.uki/work 0 0
EOF
cat > "${fake_proc_clean}/meminfo" <<'EOF'
MemTotal:        4096000 kB
SwapTotal:             0 kB
EOF
cat > "${fake_proc_clean}/net/tcp" <<'EOF'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:46A2 00000000:0000 0A 00000000:00000000 00:00000000 00000000 10001        0 12345 1
EOF
cat > "${fake_proc_clean}/net/udp" <<'EOF'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
EOF
cat > "${fake_proc_clean}/4242/status" <<'EOF'
Name:	elektrine-edge
State:	S (sleeping)
VmLck:	   65536 kB
EOF
cat > "${fake_proc_clean}/4242/limits" <<'EOF'
Limit                     Soft Limit           Hard Limit           Units
Max core file size        0                    0                    bytes
EOF
printf 'fake-elektrine-edge-binary-payload' > "${TMP_ROOT}/bin/elektrine-edge"
expected_edge_bin_sha="$(_sha256_hex_stdin < "${TMP_ROOT}/bin/elektrine-edge")"

att_json="$(
  NODE_ATTEST_KEY_PEM="$att_key" \
  NODE_BOOT_ID="test-boot-001" \
  NODE_KERNEL_RELEASE="6.12.0-elektrine-node-uki" \
  NODE_BOOTED_AT="2026-12-08T05:00:00Z" \
  NODE_ATTESTED_AT="2026-12-08T05:01:00Z" \
  NODE_SWAP_BYTES="0" \
  NODE_PROC_ROOT="$fake_proc_clean" \
  NODE_SHELL_ROOT="${TMP_ROOT}/empty_root" \
  NODE_BIN_DIR="${TMP_ROOT}/bin" \
  NODE_ATT_WRITE_REPORT_DATA="$rd_file" \
  build_attestation_metadata "Abc123.Nodes.Elektrine.Com." "edge_proxy,maid_exit" "false"
)"

python3 - "$att_json" "$actual_combo_a" "$rd_file" "$expected_edge_bin_sha" <<'PY'
import base64, hashlib, json, sys

payload = json.loads(sys.argv[1])
expected_digest = sys.argv[2]
rd_hex = open(sys.argv[3], "r", encoding="utf-8").read().strip()
expected_bin_sha = sys.argv[4]

assert payload["version"] == "dedicated-node-attest-v1", payload
pub_raw = base64.b64decode(payload["public_key"])
sig_raw = base64.b64decode(payload["signature"])
assert len(pub_raw) == 32, len(pub_raw)
assert len(sig_raw) == 64, len(sig_raw)

m = payload["measurements"]
assert m["hostname"] == "abc123.nodes.elektrine.com", m
assert m["role_mask_digest"] == expected_digest, (m["role_mask_digest"], expected_digest)
assert m["ram_only"] is True
assert m["readonly_root"] is True
assert m["mlockall_active"] is True
assert m["rlimit_core_zero"] is True
assert m["swap_bytes"] == 0
assert m["boot_id"] == "test-boot-001"
assert m["binary_sha256"] == expected_bin_sha, (m["binary_sha256"], expected_bin_sha)

inv = payload["runtime_invariants"]
assert inv["version"] == "zero-log-invariants-v1", inv
assert inv["all_passed"] is True, inv
assert inv["invariants_digest_hex"] == "a7a33cd6da76a6cd3ba3622ba8d895149c61c8473fd2511b018952ffabf81875", inv
assert m["runtime_invariants_digest"] == inv["invariants_digest_hex"], m

expected_rd = hashlib.sha512(
    b"elektrine-dedicated-node-sev-snp-v1\x00"
    + payload["public_key"].encode()
    + b"\x00abc123.nodes.elektrine.com\x00test-boot-001\x00"
    + expected_digest.encode()
).hexdigest()
assert rd_hex == expected_rd, (rd_hex, expected_rd)
PY
pass "build_attestation_metadata produces valid dedicated-node-attest-v1 JSON with real mlockall/rlimit/binary_sha256/runtime_invariants and SEV-SNP REPORT_DATA binding"

# Real mlockall & rlimit_core inspection MUST NOT fabricate true or trust NODE_MLOCKALL_ACTIVE override.
fake_proc_unlocked="${TMP_ROOT}/proc_unlocked"
mkdir -p "${fake_proc_unlocked}/5555" "${fake_proc_unlocked}/net"
cp "${fake_proc_clean}/mounts" "${fake_proc_unlocked}/mounts"
cp "${fake_proc_clean}/meminfo" "${fake_proc_unlocked}/meminfo"
cp "${fake_proc_clean}/net/tcp" "${fake_proc_unlocked}/net/tcp"
cp "${fake_proc_clean}/net/udp" "${fake_proc_unlocked}/net/udp"
cat > "${fake_proc_unlocked}/5555/status" <<'EOF'
Name:	elektrine-edge
VmLck:	       0 kB
EOF
cat > "${fake_proc_unlocked}/5555/limits" <<'EOF'
Limit                     Soft Limit           Hard Limit           Units
Max core file size        unlimited            unlimited            bytes
EOF
unlocked_json="$(
  NODE_ATTEST_KEY_PEM="$att_key" \
  NODE_BOOT_ID="test-boot-003" \
  NODE_KERNEL_RELEASE="6.12.0-elektrine-node-uki" \
  NODE_BOOTED_AT="2026-12-08T05:00:00Z" \
  NODE_ATTESTED_AT="2026-12-08T05:01:00Z" \
  NODE_SWAP_BYTES="0" \
  NODE_MLOCKALL_ACTIVE="true" \
  NODE_PROC_ROOT="$fake_proc_unlocked" \
  NODE_SHELL_ROOT="${TMP_ROOT}/empty_root" \
  build_attestation_metadata "unlocked.nodes.elektrine.com" "edge_proxy" "false"
)"
python3 - "$unlocked_json" <<'PY'
import json, sys
m = json.loads(sys.argv[1])["measurements"]
assert m["ram_only"] is True, m
assert m["mlockall_active"] is False, f"must not fabricate mlockall_active or trust env override: {m}"
assert m["rlimit_core_zero"] is False, f"must inspect real rlimit_core instead of mutating ulimit: {m}"
PY
pass "build_attestation_metadata reports real VmLck and RLIMIT_CORE without fabricating true or trusting NODE_MLOCKALL_ACTIVE"

dirty_mounts_file="${TMP_ROOT}/proc_mounts_dirty"
cat > "$dirty_mounts_file" <<'EOF'
/dev/vda1 / ext4 rw,relatime 0 0
EOF
dirty_json="$(
  NODE_ATTEST_KEY_PEM="$att_key" \
  NODE_BOOT_ID="test-boot-002" \
  NODE_KERNEL_RELEASE="6.12.0-generic" \
  NODE_BOOTED_AT="2026-12-08T05:00:00Z" \
  NODE_ATTESTED_AT="2026-12-08T05:01:00Z" \
  NODE_SWAP_BYTES="0" \
  NODE_PROC_ROOT="$fake_proc_unlocked" \
  NODE_PROC_MOUNTS_FILE="$dirty_mounts_file" \
  NODE_SHELL_ROOT="${TMP_ROOT}/empty_root" \
  build_attestation_metadata "dirty.nodes.elektrine.com" "edge_proxy" "false"
)"
python3 - "$dirty_json" <<'PY'
import json, sys
payload = json.loads(sys.argv[1])
m = payload["measurements"]
assert m["ram_only"] is False, m
assert m["readonly_root"] is False, m
assert m["mlockall_active"] is False, m
assert payload["runtime_invariants"]["all_passed"] is False, payload["runtime_invariants"]
PY
pass "build_attestation_metadata honestly reports ram_only=false, readonly_root=false, and failing runtime_invariants on writable root"

pub_b64="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["public_key"])' "$att_json")"
rd_fn="$(compute_sev_snp_report_data_hex "$pub_b64" "Abc123.Nodes.Elektrine.Com." "test-boot-001" "$actual_combo_a")"
assert_eq "$(tr -d '[:space:]' < "$rd_file")" "$rd_fn" \
  "compute_sev_snp_report_data_hex matches build_attestation_metadata REPORT_DATA"

# When Elixir is available, verify the Ed25519 signature and REPORT_DATA using Erlang :crypto!
if command -v elixir >/dev/null 2>&1; then
  elixir_verify_out="$(
    elixir -e '
      [json_path, expected_rd_hex] = System.argv()
      raw = File.read!(json_path)
      # Minimal JSON decode via OTP :json (OTP 27+)
      payload = :json.decode(raw)
      pub_b64 = payload["public_key"]
      pub = Base.decode64!(pub_b64)
      sig = Base.decode64!(payload["signature"])
      m = payload["measurements"]

      canonical_val = fn
        true -> "true"
        false -> "false"
        i when is_integer(i) -> Integer.to_string(i)
        s when is_binary(s) -> s
      end

      lines =
        m
        |> Enum.reject(fn {_k, v} -> is_nil(v) or is_map(v) end)
        |> Enum.sort_by(fn {k, _v} -> k end)
        |> Enum.map_join("\n", fn {k, v} -> "#{k}=#{canonical_val.(v)}" end)

      canonical = "dedicated-node-attest-v1\n" <> lines <> "\n"
      sig_ok = :crypto.verify(:eddsa, :none, canonical, sig, [pub, :ed25519])

      rd =
        :crypto.hash(
          :sha512,
          "elektrine-dedicated-node-sev-snp-v1\0" <>
            pub_b64 <> "\0" <> m["hostname"] <> "\0" <> m["boot_id"] <> "\0" <> m["role_mask_digest"]
        )
        |> Base.encode16(case: :lower)

      if sig_ok and rd == expected_rd_hex do
        IO.puts("OK")
      else
        IO.puts("MISMATCH sig_ok=#{sig_ok} rd=#{rd}")
        System.halt(1)
      end
    ' <(printf '%s' "$att_json") "$rd_fn"
  )"
  assert_eq "OK" "$elixir_verify_out" \
    "Elixir :crypto verifies Ed25519 attestation signature and SEV-SNP REPORT_DATA bit-for-bit"
fi

# -- 6. Sealed node.env Loader (Fail-Closed Checks) --------------------------

good_env="${TMP_ROOT}/good.env"
cat > "$good_env" <<EOF
NODE_PUBLIC_ID=nod_abcdef123456
NODE_HOSTNAME=abc123.nodes.elektrine.com
NODE_ROLES=edge_proxy,maid_exit
NODE_RSPAMD_ENABLED=false
NODE_ROLE_MASK_DIGEST=${actual_combo_a}
NODE_API_KEY=secret_api_key_value
NODE_WEBHOOK_SECRET=secret_webhook_value
ELEKTRINE_API_BASE_URL=https://elektrine.com
EOF

load_node_env "$good_env"
assert_eq "nod_abcdef123456" "$NODE_PUBLIC_ID" "load_node_env parses NODE_PUBLIC_ID"
assert_eq "edge_proxy,maid_exit" "$NODE_ROLES" "load_node_env parses and normalizes NODE_ROLES"
assert_eq "$actual_combo_a" "$NODE_COMPUTED_ROLE_MASK_DIGEST" "load_node_env verifies matching NODE_ROLE_MASK_DIGEST"

# Symlink rejected
link_env="${TMP_ROOT}/link.env"
ln -s "$good_env" "$link_env"
assert_fails "load_node_env rejects symlink node.env" load_node_env "$link_env"

# Digest mismatch rejected
bad_digest_env="${TMP_ROOT}/bad-digest.env"
sed "s/${actual_combo_a}/0000000000000000000000000000000000000000000000000000000000000000/" "$good_env" > "$bad_digest_env"
assert_fails "load_node_env fails closed on role_mask_digest mismatch" load_node_env "$bad_digest_env"

# Untrusted API URL rejected
bad_url_env="${TMP_ROOT}/bad-url.env"
sed 's|https://elektrine.com|https://evil.example|' "$good_env" > "$bad_url_env"
assert_fails "load_node_env rejects untrusted ELEKTRINE_API_BASE_URL" load_node_env "$bad_url_env"

# Shell metacharacter rejected
inject_env="${TMP_ROOT}/inject.env"
sed 's|secret_api_key_value|$(id)|' "$good_env" > "$inject_env"
assert_fails "load_node_env rejects shell metacharacters" load_node_env "$inject_env"

# Unknown role in node.env rejected
bad_role_env="${TMP_ROOT}/bad-role.env"
sed 's|edge_proxy,maid_exit|maid_exit,ssh_backdoor|' "$good_env" > "$bad_role_env"
assert_fails "load_node_env rejects unknown role in NODE_ROLES" load_node_env "$bad_role_env"

# NODE_MLOCKALL_ACTIVE override rejected in node.env
mlock_override_env="${TMP_ROOT}/mlock-override.env"
cat "$good_env" > "$mlock_override_env"
printf 'NODE_MLOCKALL_ACTIVE=true\n' >> "$mlock_override_env"
assert_fails "load_node_env rejects NODE_MLOCKALL_ACTIVE trust override" load_node_env "$mlock_override_env"

# Role runtime env generation emits EDGE_SITE_TOKEN, EDGE_OHTTP_GATEWAY_URL, edge signing vars,
# maid keys + SERVER_ID, kt_witness vars, ephemeral mta_relay TLS cert, and Caddy :8443 snippet.
full_roles_digest="$(compute_role_mask_digest "edge_proxy,maid_exit,kt_witness,mta_relay" "false")"
full_env="${TMP_ROOT}/full.env"
cat > "$full_env" <<EOF
NODE_PUBLIC_ID=nod_full123456
NODE_HOSTNAME=full.nodes.elektrine.com
NODE_ROLES=edge_proxy,maid_exit,kt_witness,mta_relay
NODE_RSPAMD_ENABLED=false
NODE_ROLE_MASK_DIGEST=${full_roles_digest}
NODE_API_KEY=secret_node_api_key
NODE_WEBHOOK_SECRET=secret_webhook_value
ELEKTRINE_API_BASE_URL=https://elektrine.com
EDGE_SITE_TOKEN=ess_dedicated_site_token
EDGE_SITE_HMAC_SECRET=edge_hmac_secret_val
EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
MAID_SERVER_ID=77
MAID_FLEET_REGISTRATION_KEY=maid_fleet_reg_val
KT_WITNESS_LOG_ORIGIN=elektrine.com/kt/v1
KT_WITNESS_LOG_PUBKEY=dGVzdHB1YmtleQ==
KT_WITNESS_LOGS=elektrine.com/kt/v1|dGVzdHB1YmtleQ==
NODE_KT_WITNESS_PUBLIC_KEY=dGVzdGt0cHVi
NODE_WG_PUBLIC_KEY=dGVzdHdncHVi
NODE_ONION_ADDRESS=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion
EOF
load_node_env "$full_env"
assert_eq "dGVzdGt0cHVi" "$NODE_KT_WITNESS_PUBLIC_KEY" "load_node_env loads NODE_KT_WITNESS_PUBLIC_KEY"
assert_eq "dGVzdHdncHVi" "$NODE_WG_PUBLIC_KEY" "load_node_env loads NODE_WG_PUBLIC_KEY"
assert_eq "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion" "$NODE_ONION_ADDRESS" "load_node_env loads NODE_ONION_ADDRESS"
NODE_ROLE_ENV_DIR="${TMP_ROOT}/role-env" \
NODE_TLS_DIR="${TMP_ROOT}/tls" \
NODE_CADDY_SNIPPET_DIR="${TMP_ROOT}/caddy" \
NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  configure_role_runtime_env
edge_generated="$(cat "${TMP_ROOT}/role-env/edge.env")"
maid_generated="$(cat "${TMP_ROOT}/role-env/maid.env")"
kt_generated="$(cat "${TMP_ROOT}/role-env/kt-witness.env")"
mta_generated="$(cat "${TMP_ROOT}/role-env/mta.env")"
caddy_generated="$(cat "${TMP_ROOT}/caddy/node-8443.caddy")"
assert_contains "$edge_generated" "EDGE_SITE_TOKEN=ess_dedicated_site_token" \
  "configure_role_runtime_env prefers EDGE_SITE_TOKEN over NODE_API_KEY"
assert_contains "$edge_generated" "EDGE_OHTTP_GATEWAY_URL=https://elektrine.com/api/ohttp" \
  "configure_role_runtime_env writes default EDGE_OHTTP_GATEWAY_URL"
assert_contains "$edge_generated" "EDGE_SITE_HMAC_SECRET=edge_hmac_secret_val" \
  "configure_role_runtime_env forwards EDGE_SITE_HMAC_SECRET"
assert_not_contains "$edge_generated" "EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=" \
  "configure_role_runtime_env does NOT override unit-pinned EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX"
expected_maid_token="$(_derive_role_token "secret_node_api_key" "maid")"
expected_mta_token="$(_derive_role_token "secret_node_api_key" "mta_relay")"
assert_contains "$maid_generated" "API_KEY=${expected_maid_token}" \
  "configure_role_runtime_env writes domain-separated maid subkey as API_KEY"
assert_not_contains "$maid_generated" "API_KEY=secret_node_api_key" \
  "configure_role_runtime_env never writes raw NODE_API_KEY into maid.env"
assert_contains "$mta_generated" "MTA_INBOUND_API_KEY=${expected_mta_token}" \
  "configure_role_runtime_env writes domain-separated mta_relay subkey into mta.env (inbound)"
assert_contains "$mta_generated" "MTA_OUTBOUND_API_KEY=${expected_mta_token}" \
  "configure_role_runtime_env writes domain-separated mta_relay subkey into mta.env (outbound)"
assert_not_contains "$mta_generated" "secret_node_api_key" \
  "configure_role_runtime_env never writes raw NODE_API_KEY into mta.env"
assert_not_contains "$edge_generated" "secret_node_api_key" \
  "configure_role_runtime_env never writes raw NODE_API_KEY into edge.env"
assert_not_contains "$kt_generated" "secret_node_api_key" \
  "configure_role_runtime_env never writes raw NODE_API_KEY into kt-witness.env"
assert_contains "$maid_generated" "DNS_FILTERING_RELAY=1" \
  "configure_role_runtime_env enables DNS_FILTERING_RELAY for maid_exit"
assert_contains "$maid_generated" "SERVER_ID=77" \
  "configure_role_runtime_env writes SERVER_ID from MAID_SERVER_ID for maid_exit"
assert_contains "$maid_generated" "MAID_FLEET_REGISTRATION_KEY=maid_fleet_reg_val" \
  "configure_role_runtime_env forwards MAID_FLEET_REGISTRATION_KEY"
assert_contains "$kt_generated" "KT_WITNESS_LISTEN=127.0.0.1:8090" \
  "configure_role_runtime_env binds kt_witness on loopback behind Caddy TLS :8443"
assert_contains "$kt_generated" "KT_WITNESS_LOG_ORIGIN=elektrine.com/kt/v1" \
  "configure_role_runtime_env forwards KT_WITNESS_LOG_ORIGIN"
assert_contains "$kt_generated" "KT_WITNESS_LOG_PUBKEY=dGVzdHB1YmtleQ==" \
  "configure_role_runtime_env forwards KT_WITNESS_LOG_PUBKEY"
assert_contains "$kt_generated" "KT_WITNESS_LOGS=elektrine.com/kt/v1|dGVzdHB1YmtleQ==" \
  "configure_role_runtime_env forwards KT_WITNESS_LOGS"
assert_contains "$mta_generated" "PHOENIX_BASE_URL=https://elektrine.com" \
  "configure_role_runtime_env keeps mta_relay PHOENIX_BASE_URL on control plane edge URL"
assert_contains "$mta_generated" "MTA_WEBHOOK_URL=https://elektrine.com/api/mta/inbound" \
  "configure_role_runtime_env keeps mta_relay MTA_WEBHOOK_URL on control plane edge URL"
assert_contains "$mta_generated" "ELEKTRINE_PRIMARY_DOMAIN=full.nodes.elektrine.com" \
  "configure_role_runtime_env writes ELEKTRINE_PRIMARY_DOMAIN for mta-outbound"
assert_contains "$mta_generated" "ELEKTRINE_PRIMARY_DOMAINS=full.nodes.elektrine.com" \
  "configure_role_runtime_env writes ELEKTRINE_PRIMARY_DOMAINS for mta-inbound"
assert_contains "$mta_generated" "ELEKTRINE_MX_ENCLAVE_TLS=1" \
  "configure_role_runtime_env enables enclave MX TLS for mta_relay"
assert_contains "$mta_generated" "ELEKTRINE_STATE_SEAL_KEY_HEX=" \
  "configure_role_runtime_env writes ELEKTRINE_STATE_SEAL_KEY_HEX for mta_relay DKIM and state sealing"
mta_seal_hex="$(awk -F= '$1=="ELEKTRINE_STATE_SEAL_KEY_HEX"{print $2; exit}' "${TMP_ROOT}/role-env/mta.env")"
assert_eq "yes" "$( [[ "$mta_seal_hex" =~ ^[0-9a-f]{64}$ ]] && echo yes || echo no )" \
  "ELEKTRINE_STATE_SEAL_KEY_HEX is a valid 64-char lowercase hex key"
assert_contains "$mta_generated" "ELEKTRINE_MX_TLS_SIGNCSR_URL=https://elektrine.com/api/compute/" \
  "configure_role_runtime_env configures dedicated MX TLS CSR signing URL"
assert_contains "$mta_generated" "ELEKTRINE_TLS_CERT=${TMP_ROOT}/mx-tls/fullchain.pem" \
  "configure_role_runtime_env points mta_relay at dedicated mx-tls cert path"
assert_contains "$mta_generated" "ELEKTRINE_TLS_KEY=${TMP_ROOT}/mx-tls/privkey.pem" \
  "configure_role_runtime_env points mta_relay at dedicated mx-tls key path"
assert_eq "yes" "$( [[ -s "${TMP_ROOT}/tls/fullchain.pem" && -s "${TMP_ROOT}/tls/privkey.pem" && -s "${TMP_ROOT}/mx-tls/fullchain.pem" && -s "${TMP_ROOT}/mx-tls/privkey.pem" ]] && echo yes || echo no )" \
  "control TLS and initial mx-tls cert & key exist and are non-empty"
assert_contains "$caddy_generated" "https://:8443" \
  "configure_role_runtime_env writes Caddy :8443 TLS listener for mta_relay/kt_witness"
assert_contains "$caddy_generated" "reverse_proxy 127.0.0.1:18080" \
  "Caddy :8443 proxies mta-outbound"
assert_contains "$caddy_generated" "reverse_proxy 127.0.0.1:8090" \
  "Caddy :8443 proxies kt-witness"

# -- 7. Cmdline Bootstrap Validation & SEV-SNP Attested Delivery -------------

boot_expected_digest="$(compute_role_mask_digest "edge_proxy,maid_exit" "false")"
boot_sample_nonce="nonce_validation_sample_123456"

# Invalid node_id rejected
cmdline_bad_id="${TMP_ROOT}/cmdline_bad_id"
printf 'elektrine.node_id=../evil elektrine.control_plane=http://127.0.0.1:18080 elektrine.bootstrap_nonce=%s\n' \
  "$boot_sample_nonce" > "$cmdline_bad_id"
assert_fails "bootstrap_node_env_from_cmdline rejects invalid node_id" \
  bootstrap_node_env_from_cmdline "${TMP_ROOT}/ram/bad_id.env" "$cmdline_bad_id"

# Untrusted non-HTTPS and untrusted HTTPS control_plane hosts rejected (pinned strictly to *.elektrine.com or 127.0.0.1:<port>)
cmdline_http_remote="${TMP_ROOT}/cmdline_http_remote"
printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://evil.example elektrine.bootstrap_nonce=%s\n' \
  "$boot_sample_nonce" > "$cmdline_http_remote"
assert_fails "bootstrap_node_env_from_cmdline rejects non-HTTPS non-loopback control_plane" \
  bootstrap_node_env_from_cmdline "${TMP_ROOT}/ram/bad_cp.env" "$cmdline_http_remote"

for bad_cp in \
  "https://evil.example" \
  "https://elektrine.com.evil.example" \
  "https://notelektrine.com" \
  "http://127.0.0.1"; do
  cmdline_bad_cp="${TMP_ROOT}/cmdline_bad_cp"
  printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=%s elektrine.bootstrap_nonce=%s\n' \
    "$bad_cp" "$boot_sample_nonce" > "$cmdline_bad_cp"
  assert_fails "bootstrap_node_env_from_cmdline rejects untrusted control_plane ${bad_cp}" \
    bootstrap_node_env_from_cmdline "${TMP_ROOT}/ram/bad_cp_host.env" "$cmdline_bad_cp"
done

# Missing bootstrap_nonce (and removed legacy plaintext bootstrap_token) rejected
cmdline_no_nonce="${TMP_ROOT}/cmdline_no_nonce"
printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://127.0.0.1:18080\n' \
  > "$cmdline_no_nonce"
assert_fails "bootstrap_node_env_from_cmdline rejects missing bootstrap_nonce" \
  bootstrap_node_env_from_cmdline "${TMP_ROOT}/ram/no_nonce.env" "$cmdline_no_nonce"

cmdline_legacy_tok="${TMP_ROOT}/cmdline_legacy_tok"
printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://127.0.0.1:18080 elektrine.bootstrap_token=legacy_plaintext_token_12345\n' \
  > "$cmdline_legacy_tok"
assert_fails "bootstrap_node_env_from_cmdline rejects removed legacy plaintext bootstrap_token" \
  bootstrap_node_env_from_cmdline "${TMP_ROOT}/ram/legacy_tok.env" "$cmdline_legacy_tok"

# Symlink destination rejected
mkdir -p "${TMP_ROOT}/ram"
touch "${TMP_ROOT}/ram/symlink_target.env"
boot_symlink="${TMP_ROOT}/ram/link.env"
ln -s "${TMP_ROOT}/ram/symlink_target.env" "$boot_symlink"
cmdline_symlink="${TMP_ROOT}/cmdline_symlink"
printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://127.0.0.1:18080 elektrine.bootstrap_nonce=%s\n' \
  "$boot_sample_nonce" > "$cmdline_symlink"
assert_fails "bootstrap_node_env_from_cmdline rejects symlink destination" \
  bootstrap_node_env_from_cmdline "$boot_symlink" "$cmdline_symlink"

# -- 7b. SEV-SNP Attestation-Gated X25519+HKDF+AES-256-GCM Bootstrap ---------

att_port_file="${TMP_ROOT}/mock_attested_bootstrap_port"
boot_cp_priv="${TMP_ROOT}/boot-cp-ed25519.pem"
openssl genpkey -algorithm ED25519 -out "$boot_cp_priv" 2>/dev/null
boot_cp_pub_hex="$(python3 -c 'import subprocess, sys; der = subprocess.check_output(["openssl", "pkey", "-in", sys.argv[1], "-pubout", "-outform", "DER"], stderr=subprocess.DEVNULL); print(der[-32:].hex())' "$boot_cp_priv")"
mock_sev_cmd="${TMP_ROOT}/mock_sev_report.py"
cat > "$mock_sev_cmd" <<'PY'
#!/usr/bin/env python3
import base64, sys
rd_hex = sys.argv[1].strip()
rd = bytes.fromhex(rd_hex)
assert len(rd) == 64
# AMD SEV-SNP attestation report is 1184 bytes with REPORT_DATA at 0x50..0x90.
report = bytearray(1184)
report[0:4] = (2).to_bytes(4, "little")
report[0x50:0x90] = rd
print(base64.b64encode(bytes(report)).decode("ascii"))
PY
chmod 0755 "$mock_sev_cmd"

python3 - "$att_port_file" "$boot_expected_digest" "$boot_cp_priv" <<'PY' &
import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile

port_file, expected_digest, cp_priv_pem = sys.argv[1:4]
expected_path = "/api/compute/nodes/nod_abcdef123456/bootstrap"
X25519_SPKI_PREFIX = bytes.fromhex("302a300506032b656e032100")

node_env_text = "\n".join([
    "EDGE_OHTTP_GATEWAY_URL=https://elektrine.com/api/ohttp",
    "ELEKTRINE_API_BASE_URL=https://elektrine.com",
    "NODE_API_KEY=attested_node_api_key_value",
    "NODE_CONTROL_PLANE_URL=https://elektrine.com",
    "NODE_CUSTOM_DOMAIN=",
    "NODE_HOSTNAME=abc123.nodes.elektrine.com",
    "NODE_PUBLIC_ID=nod_abcdef123456",
    f"NODE_ROLE_MASK_DIGEST={expected_digest}",
    "NODE_ROLES=edge_proxy,maid_exit",
    "NODE_RSPAMD_ENABLED=false",
    "NODE_WEBHOOK_SECRET=attested_webhook_secret_value",
]) + "\n"


def load_libcrypto():
    cands = [
        "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
        "/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
        "/lib/x86_64-linux-gnu/libcrypto.so.3",
        "libcrypto.so.3",
    ]
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        real_bin = os.path.realpath(openssl_bin)
        prefix_lib = os.path.join(os.path.dirname(os.path.dirname(real_bin)), "lib")
        for name in ("libcrypto.so.3", "libcrypto.dylib", "libcrypto.4.dylib", "libcrypto.3.dylib"):
            p = os.path.join(prefix_lib, name)
            if os.path.exists(p):
                cands.insert(0, p)
    cands.extend(["/opt/homebrew/lib/libcrypto.dylib", "/usr/local/lib/libcrypto.dylib"])
    for c in cands:
        try:
            lib = ctypes.CDLL(c)
            if hasattr(lib, "EVP_aes_256_gcm") and hasattr(lib, "EVP_EncryptInit_ex"):
                return lib
        except OSError:
            continue
    raise RuntimeError("no libcrypto")


def aes_256_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes):
    lib = load_libcrypto()
    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
    lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_void_p, ctypes.c_int]
    lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]

    key_buf = ctypes.create_string_buffer(key, 32)
    nonce_buf = ctypes.create_string_buffer(nonce, 12)
    aad_buf = ctypes.create_string_buffer(aad, len(aad))
    pt_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ct_buf = ctypes.create_string_buffer(len(plaintext) + 16)
    fin_buf = ctypes.create_string_buffer(16)
    tag_buf = ctypes.create_string_buffer(16)

    ctx = lib.EVP_CIPHER_CTX_new()
    try:
        assert lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) == 1
        assert lib.EVP_CIPHER_CTX_ctrl(ctx, 0x9, 12, None) == 1
        assert lib.EVP_EncryptInit_ex(ctx, None, None, ctypes.byref(key_buf), ctypes.byref(nonce_buf)) == 1
        outlen = ctypes.c_int(0)
        assert lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), ctypes.byref(aad_buf), len(aad)) == 1
        assert lib.EVP_EncryptUpdate(ctx, ctypes.byref(ct_buf), ctypes.byref(outlen), ctypes.byref(pt_buf), len(plaintext)) == 1
        n1 = outlen.value
        assert lib.EVP_EncryptFinal_ex(ctx, ctypes.byref(fin_buf), ctypes.byref(outlen)) == 1
        ct = ct_buf.raw[:n1] + fin_buf.raw[:outlen.value]
        assert lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, ctypes.byref(tag_buf)) == 1
        return ct, tag_buf.raw
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def seal_box(node_id: str, b_nonce: str, guest_pub_b64: str, aad_override=None):
    guest_pub = base64.b64decode(guest_pub_b64, validate=True)
    assert len(guest_pub) == 32
    with tempfile.TemporaryDirectory() as d:
        srv_priv = os.path.join(d, "srv.pem")
        peer_pem = os.path.join(d, "guest.pem")
        subprocess.check_call(["openssl", "genpkey", "-algorithm", "X25519", "-out", srv_priv], stderr=subprocess.DEVNULL)
        srv_der = subprocess.check_output(["openssl", "pkey", "-in", srv_priv, "-pubout", "-outform", "DER"], stderr=subprocess.DEVNULL)
        srv_pub = srv_der[12:44]
        with open(peer_pem, "w", encoding="utf-8") as fh:
            fh.write("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(X25519_SPKI_PREFIX + guest_pub).decode() + "\n-----END PUBLIC KEY-----\n")
        shared = subprocess.check_output(["openssl", "pkeyutl", "-derive", "-inkey", srv_priv, "-peerkey", peer_pem], stderr=subprocess.DEVNULL)
    aad = (aad_override or f"elektrine-node-bootstrap-v1:{node_id}:{b_nonce}").encode("utf-8")
    salt = hashlib.sha256(f"elektrine-node-bootstrap-v1:{node_id}:{b_nonce}".encode("utf-8")).digest()
    prk = hmac.new(salt, shared, hashlib.sha256).digest()
    aes_key = hmac.new(prk, b"elektrine-node-bootstrap-env-v1\x01", hashlib.sha256).digest()
    iv = os.urandom(12)
    ct, tag = aes_256_gcm_encrypt(aes_key, iv, node_env_text.encode("utf-8"), aad)
    srv_pub_b64 = base64.b64encode(srv_pub).decode("ascii")
    iv_b64 = base64.b64encode(iv).decode("ascii")
    ct_b64 = base64.b64encode(ct).decode("ascii")
    tag_b64 = base64.b64encode(tag).decode("ascii")
    ct_hash = hashlib.sha256(ct).hexdigest()
    sig_payload = f"elektrine-node-bootstrap-sig-v1\n{node_id}\n{b_nonce}\n{srv_pub_b64}\n{iv_b64}\n{ct_hash}\n{tag_b64}".encode("utf-8")
    with tempfile.TemporaryDirectory() as sd:
        msg_path = os.path.join(sd, "msg")
        with open(msg_path, "wb") as fh:
            fh.write(sig_payload)
        sig = subprocess.check_output(
            ["openssl", "pkeyutl", "-sign", "-inkey", cp_priv_pem, "-rawin", "-in", msg_path],
            stderr=subprocess.DEVNULL,
        )
    return {
        "version": "node-bootstrap-box-v1",
        "server_x25519_public_key": srv_pub_b64,
        "nonce": iv_b64,
        "ciphertext": ct_b64,
        "tag": tag_b64,
        "control_plane_signature": base64.b64encode(sig).decode("ascii"),
    }


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length > 0 else b"{}"
        req = json.loads(raw.decode("utf-8"))
        if self.path != expected_path:
            self.send_response(404)
            self.end_headers()
            return

        # Must NOT require or send Authorization header in attested mode
        b_nonce = req.get("bootstrap_nonce", "")
        guest_pub_b64 = req.get("x25519_public_key", "")
        report_b64 = req.get("sev_snp_report", "")
        report = base64.b64decode(report_b64)
        expected_rd = hashlib.sha512(
            f"elektrine-node-bootstrap-v1:nod_abcdef123456:{b_nonce}:{guest_pub_b64}".encode("utf-8")
        ).digest()
        if len(report) != 1184 or report[0x50:0x90] != expected_rd:
            body = json.dumps({"ok": False, "error": "report_data_mismatch"}).encode("utf-8")
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if b_nonce == "nonce_plaintext_downgrade":
            resp = {"ok": True, "node_env": node_env_text}
        elif b_nonce == "nonce_tamper_ct":
            box = seal_box("nod_abcdef123456", b_nonce, guest_pub_b64)
            ct = bytearray(base64.b64decode(box["ciphertext"]))
            ct[0] ^= 0x01
            box["ciphertext"] = base64.b64encode(bytes(ct)).decode("ascii")
            resp = {"ok": True, **box}
        elif b_nonce == "nonce_tamper_tag":
            box = seal_box("nod_abcdef123456", b_nonce, guest_pub_b64)
            tg = bytearray(base64.b64decode(box["tag"]))
            tg[-1] ^= 0x80
            box["tag"] = base64.b64encode(bytes(tg)).decode("ascii")
            resp = {"ok": True, **box}
        elif b_nonce == "nonce_tamper_aad":
            box = seal_box(
                "nod_abcdef123456",
                b_nonce,
                guest_pub_b64,
                aad_override="elektrine-node-bootstrap-v1:nod_abcdef123456:wrong_nonce",
            )
            resp = {"ok": True, **box}
        elif b_nonce == "nonce_tamper_sig":
            box = seal_box("nod_abcdef123456", b_nonce, guest_pub_b64)
            sg = bytearray(base64.b64decode(box["control_plane_signature"]))
            sg[0] ^= 0x01
            box["control_plane_signature"] = base64.b64encode(bytes(sg)).decode("ascii")
            resp = {"ok": True, **box}
        elif b_nonce == "nonce_nested_box":
            box = seal_box("nod_abcdef123456", b_nonce, guest_pub_b64)
            resp = {"ok": True, "encrypted_node_env": box}
        else:
            box = seal_box("nod_abcdef123456", b_nonce, guest_pub_b64)
            resp = {"ok": True, **box}

        body = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w", encoding="utf-8") as fh:
    fh.write(str(server.server_address[1]))
server.serve_forever()
PY
ATTESTED_SERVER_PID=$!

att_port=""
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if [[ -s "$att_port_file" ]]; then
    att_port="$(tr -d '[:space:]' < "$att_port_file")"
    break
  fi
  sleep 0.1
done
assert_neq "" "$att_port" "mock attested bootstrap HTTP server bound local port"

# Round-trip attested X25519 + HKDF-SHA256 + AES-256-GCM bootstrap (no plaintext bootstrap_token!)
cmdline_att="${TMP_ROOT}/cmdline_attested"
printf 'console=ttyS0 elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://127.0.0.1:%s elektrine.bootstrap_nonce=nonce_valid_roundtrip_12345\n' \
  "$att_port" > "$cmdline_att"
att_env_out="${TMP_ROOT}/ram/attested-node.env"
NODE_ENV_PATH="$att_env_out" \
NODE_CMDLINE_PATH="$cmdline_att" \
NODE_SEV_SNP_REPORT_CMD="python3 ${mock_sev_cmd}" \
NODE_BOOT_CONTROL_PLANE_PUBKEY_HEX="$boot_cp_pub_hex" \
NODE_BOOTSTRAP_MAX_ATTEMPTS=1 \
  bootstrap_node_env_from_cmdline >/dev/null

assert_eq "0600" \
  "$(python3 -c 'import os,stat,sys; print(f"{stat.S_IMODE(os.stat(sys.argv[1]).st_mode):04o}")' "$att_env_out")" \
  "attested bootstrap writes decrypted node.env atomically with mode 0600"

load_node_env "$att_env_out"
assert_eq "nod_abcdef123456" "$NODE_PUBLIC_ID" "attested node.env loads NODE_PUBLIC_ID"
assert_eq "attested_node_api_key_value" "$NODE_API_KEY" "attested node.env decrypts NODE_API_KEY"
assert_eq "$boot_expected_digest" "$NODE_COMPUTED_ROLE_MASK_DIGEST" "attested node.env passes role_mask_digest verification"

# Nested encrypted_node_env envelope variant also decrypts cleanly
cmdline_nested="${TMP_ROOT}/cmdline_nested"
printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://127.0.0.1:%s elektrine.bootstrap_nonce=nonce_nested_box\n' \
  "$att_port" > "$cmdline_nested"
nested_env_out="${TMP_ROOT}/ram/nested-node.env"
NODE_ENV_PATH="$nested_env_out" \
NODE_CMDLINE_PATH="$cmdline_nested" \
NODE_SEV_SNP_REPORT_CMD="python3 ${mock_sev_cmd}" \
NODE_BOOT_CONTROL_PLANE_PUBKEY_HEX="$boot_cp_pub_hex" \
NODE_BOOTSTRAP_MAX_ATTEMPTS=1 \
  bootstrap_node_env_from_cmdline >/dev/null
load_node_env "$nested_env_out"
assert_eq "attested_node_api_key_value" "$NODE_API_KEY" "attested bootstrap supports nested encrypted_node_env box"

# Tampered ciphertext, tampered tag, tampered signature, AAD mismatch, and plaintext downgrade MUST ALL FAIL CLOSED
for tamper_nonce in nonce_tamper_ct nonce_tamper_tag nonce_tamper_sig nonce_tamper_aad nonce_plaintext_downgrade; do
  cmdline_t="${TMP_ROOT}/cmdline_${tamper_nonce}"
  printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://127.0.0.1:%s elektrine.bootstrap_nonce=%s\n' \
    "$att_port" "$tamper_nonce" > "$cmdline_t"
  tamper_out="${TMP_ROOT}/ram/${tamper_nonce}.env"
  assert_fails "attested bootstrap fails closed on ${tamper_nonce}" \
    env NODE_ENV_PATH="$tamper_out" NODE_CMDLINE_PATH="$cmdline_t" NODE_SEV_SNP_REPORT_CMD="python3 ${mock_sev_cmd}" NODE_BOOT_CONTROL_PLANE_PUBKEY_HEX="$boot_cp_pub_hex" NODE_BOOTSTRAP_MAX_ATTEMPTS=1 \
    bash -c 'NODE_BOOTSTRAP_LIB_ONLY=1 source "$1"; bootstrap_node_env_from_cmdline' _ "$BOOTSTRAP_SH"
  assert_eq "missing" "$( [[ -e "$tamper_out" ]] && echo exists || echo missing )" \
    "attested bootstrap leaves no node.env file on ${tamper_nonce}"
done

# bootstrap_nonce without /dev/sev-guest or NODE_SEV_SNP_REPORT_CMD fails closed
assert_fails "bootstrap_node_env_from_cmdline fails closed when bootstrap_nonce lacks SEV-SNP device" \
  env NODE_ENV_PATH="${TMP_ROOT}/ram/no_sev.env" NODE_CMDLINE_PATH="$cmdline_att" NODE_SEV_GUEST_DEV="${TMP_ROOT}/no-such-dev" NODE_SEV_SNP_REPORT_CMD="" NODE_BOOTSTRAP_MAX_ATTEMPTS=1 \
  bash -c 'NODE_BOOTSTRAP_LIB_ONLY=1 source "$1"; bootstrap_node_env_from_cmdline' _ "$BOOTSTRAP_SH"

# Cross-check exact wire format against Elixir :crypto (matching Wave R4-E server encryption bit-for-bit!)
if command -v elixir >/dev/null 2>&1; then
  elixir_box_port_file="${TMP_ROOT}/elixir_box_port"
  elixir -e '
    [node_id, b_nonce, expected_digest] = System.argv()
    {guest_pub, guest_priv} = :crypto.generate_key(:ecdh, :x25519)
    {srv_pub, srv_priv} = :crypto.generate_key(:ecdh, :x25519)
    shared_srv = :crypto.compute_key(:ecdh, guest_pub, srv_priv, :x25519)
    shared_gst = :crypto.compute_key(:ecdh, srv_pub, guest_priv, :x25519)
    ^shared_srv = shared_gst

    aad = "elektrine-node-bootstrap-v1:" <> node_id <> ":" <> b_nonce
    salt = :crypto.hash(:sha256, aad)
    prk = :crypto.mac(:hmac, :sha256, salt, shared_srv)
    key = :crypto.mac(:hmac, :sha256, prk, "elektrine-node-bootstrap-env-v1" <> <<1>>)
    iv = :crypto.strong_rand_bytes(12)
    pt = "NODE_PUBLIC_ID=" <> node_id <> "\nNODE_ROLE_MASK_DIGEST=" <> expected_digest <> "\n"
    {ct, tag} = :crypto.crypto_one_time_aead(:aes_256_gcm, key, iv, pt, aad, 16, true)

    rd = :crypto.hash(:sha512, aad <> ":" <> Base.encode64(guest_pub)) |> Base.encode16(case: :lower)
    IO.puts(Enum.join([
      Base.encode64(guest_pub),
      rd,
      Base.encode64(key),
      Base.encode64(iv),
      Base.encode64(ct),
      Base.encode64(tag),
      Base.encode64(pt)
    ], "|"))
  ' "nod_abcdef123456" "nonce_elixir_wire_99" "$boot_expected_digest" > "$elixir_box_port_file"

  IFS='|' read -r ex_gpub ex_rd ex_key ex_iv ex_ct ex_tag ex_pt < "$elixir_box_port_file"
  bash_rd="$(compute_bootstrap_report_data_hex "nod_abcdef123456" "nonce_elixir_wire_99" "$ex_gpub")"
  assert_eq "$ex_rd" "$bash_rd" \
    "compute_bootstrap_report_data_hex matches Elixir SHA-512 REPORT_DATA bit-for-bit"
fi

# -- 8. Origin API Endpoint Assertions --------------------------------

bootstrap_src="$(cat "$BOOTSTRAP_SH")"
assert_contains "$bootstrap_src" '/api/compute/nodes/${node_id}/bootstrap' \
  "bootstrap_node_env_from_cmdline targets /api/compute/nodes/:public_id/bootstrap"
assert_contains "$bootstrap_src" '/api/compute/${NODE_PUBLIC_ID}/attest' \
  "post_node_attestation targets /api/compute/:public_id/attest"
assert_contains "$bootstrap_src" '/api/compute/${NODE_PUBLIC_ID}/heartbeat' \
  "post_node_heartbeat targets /api/compute/:public_id/heartbeat"
assert_not_contains "$bootstrap_src" "/api/node""s/" \
  "bootstrap script has no stale legacy node API paths"

# -- 9. Auto-Detected Public NIC, Node Caddyfile Split & Attested TLS Pin ----

# 9a. detect_public_iface resolves non-eth0 KVM NICs (e.g. ens3 / enp1s0) from default route
fake_ip_dir="${TMP_ROOT}/fake_ip_bin"
mkdir -p "$fake_ip_dir"
cat > "${fake_ip_dir}/ip" <<'EOF'
#!/usr/bin/env bash
if [[ "$*" == *"route show default"* ]]; then
  printf 'default via 69.80.225.1 dev ens3 proto dhcp src 69.80.225.21 metric 100\n'
  exit 0
fi
exit 1
EOF
chmod +x "${fake_ip_dir}/ip"
detected_ens3="$(PATH="${fake_ip_dir}:${PATH}" detect_public_iface)"
assert_eq "ens3" "$detected_ens3" "detect_public_iface resolves default-route NIC ens3 instead of hardcoding eth0"

nft_ens3="$(render_nftables_rules "mta_relay" "$detected_ens3")"
assert_contains "$nft_ens3" 'iifname "ens3" tcp dport { 25, 8443 } accept' \
  "mta_relay firewall binds detected NIC ens3 for SMTP + :8443"

# 9b. configure_role_runtime_env computes NODE_TLS_CERT_SHA256 & emits node-edge.caddy only for edge/ohttp roles
mta_only_caddy_dir="${TMP_ROOT}/caddy_mta_only"
mta_only_tls_dir="${TMP_ROOT}/tls_mta_only"
mta_only_env_dir="${TMP_ROOT}/role_env_mta_only"
mkdir -p "$mta_only_caddy_dir"
touch "${mta_only_caddy_dir}/node-edge.caddy"

NODE_ROLES="mta_relay"
NODE_HOSTNAME="mta-pin.nodes.elektrine.com"
NODE_API_KEY="pin_test_api_key"
NODE_WEBHOOK_SECRET="pin_test_webhook_secret"
NODE_CUSTOM_DOMAIN="example.org"
ELEKTRINE_API_BASE_URL="https://elektrine.com"
EDGE_SITE_TOKEN=""
NODE_ROLE_ENV_DIR="$mta_only_env_dir" \
NODE_TLS_DIR="$mta_only_tls_dir" \
NODE_CADDY_SNIPPET_DIR="$mta_only_caddy_dir" \
NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  configure_role_runtime_env

expected_cert_sha="$(openssl x509 -in "${mta_only_tls_dir}/fullchain.pem" -outform DER | _sha256_hex_stdin)"
assert_eq "$expected_cert_sha" "$NODE_TLS_CERT_SHA256" \
  "configure_role_runtime_env exports ephemeral cert DER SHA-256 into NODE_TLS_CERT_SHA256"
assert_eq "no" "$( [[ -e "${mta_only_caddy_dir}/node-edge.caddy" ]] && echo yes || echo no )" \
  "configure_role_runtime_env omits/removes node-edge.caddy when edge_proxy/ohttp_relay are disabled"

# 9c. build_attestation_metadata embeds and signs tls_cert_sha256
pin_att_json="$(
  NODE_ATTEST_KEY_PEM="${TMP_ROOT}/pin-attest-ed25519.pem" \
  NODE_BOOT_ID="test-boot-pin-001" \
  NODE_KERNEL_RELEASE="6.12.0-elektrine-node-uki" \
  NODE_BIN_DIR="${TMP_ROOT}/bin" \
  NODE_PROC_ROOT="$fake_proc_clean" \
  NODE_SHELL_ROOT="${TMP_ROOT}/empty_root" \
  NODE_TLS_DIR="$mta_only_tls_dir" \
  NODE_TLS_CERT_SHA256="$NODE_TLS_CERT_SHA256" \
  NODE_SEV_GUEST_DEV="${TMP_ROOT}/no-sev-guest" \
  build_attestation_metadata "mta-pin.nodes.elektrine.com" "mta_relay" "false"
)"
pin_att_val="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["measurements"].get("tls_cert_sha256", ""))' "$pin_att_json")"
assert_eq "$expected_cert_sha" "$pin_att_val" \
  "build_attestation_metadata binds tls_cert_sha256 into signed measurements"

# 9d. edge/ohttp roles emit node-edge.caddy
ohttp_caddy_dir="${TMP_ROOT}/caddy_ohttp"
NODE_ROLES="mta_relay,ohttp_relay"
NODE_ROLE_ENV_DIR="${TMP_ROOT}/role_env_ohttp" \
NODE_TLS_DIR="$mta_only_tls_dir" \
NODE_CADDY_SNIPPET_DIR="$ohttp_caddy_dir" \
NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  configure_role_runtime_env
assert_eq "yes" "$( [[ -s "${ohttp_caddy_dir}/node-edge.caddy" && -s "${ohttp_caddy_dir}/node-8443.caddy" ]] && echo yes || echo no )" \
  "configure_role_runtime_env writes both node-8443.caddy and node-edge.caddy for mta_relay+ohttp_relay"
assert_contains "$(cat "${TMP_ROOT}/role_env_ohttp/edge.env")" "EDGE_EXTRA_TLS_DOMAINS=${NODE_HOSTNAME}" \
  "ohttp_relay sets EDGE_EXTRA_TLS_DOMAINS for node hostname ACME"
assert_contains "$(cat "${ohttp_caddy_dir}/node-edge.caddy")" "https://${NODE_HOSTNAME}:18443" \
  "node-edge.caddy declares explicit ACME site block for node hostname"
assert_contains "$(cat "${ohttp_caddy_dir}/node-8443.caddy")" "auto_https off" \
  "node-8443.caddy runs standalone with auto_https off"

# 9e. mta.env always enables builtin pure-Rust mta-filter (never uses legacy rspamd socket)
assert_contains "$(cat "${mta_only_env_dir}/mta.env")" "ELEKTRINE_FILTER_MODE=builtin" \
  "mta.env always enables builtin pure-Rust mta-filter for mta_relay"
assert_not_contains "$(cat "${mta_only_env_dir}/mta.env")" "ELEKTRINE_RSPAMD_SOCKET=/run/elektrine/rspamd.sock" \
  "mta.env never sets legacy rspamd socket"

mta_rspamd_env_dir="${TMP_ROOT}/role_env_mta_rspamd"
NODE_ROLES="mta_relay"
NODE_RSPAMD_ENABLED="true"
NODE_ROLE_ENV_DIR="$mta_rspamd_env_dir" \
NODE_TLS_DIR="$mta_only_tls_dir" \
NODE_CADDY_SNIPPET_DIR="${TMP_ROOT}/caddy_mta_rspamd" \
NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  configure_role_runtime_env
NODE_RSPAMD_ENABLED="false"
assert_contains "$(cat "${mta_rspamd_env_dir}/mta.env")" "ELEKTRINE_FILTER_MODE=builtin" \
  "mta.env sets ELEKTRINE_FILTER_MODE=builtin when NODE_RSPAMD_ENABLED=true"

# 9f. tls_spki_sha256 and kernel_lockdown bound in signed attestation + ephemeral cert rotation
expected_spki_sha="$(_cert_spki_sha256_hex "${mta_only_tls_dir}/fullchain.pem")"
assert_eq "$expected_spki_sha" "$NODE_TLS_SPKI_SHA256" \
  "configure_role_runtime_env exports ephemeral cert SPKI SHA-256 into NODE_TLS_SPKI_SHA256"

fake_lockdown="${TMP_ROOT}/lockdown"
printf 'none integrity [confidentiality]\n' > "$fake_lockdown"
spki_att_json="$(
  NODE_ATTEST_KEY_PEM="${TMP_ROOT}/pin-attest-ed25519.pem" \
  NODE_BOOT_ID="test-boot-spki-001" \
  NODE_KERNEL_RELEASE="6.12.0-elektrine-node-uki" \
  NODE_BIN_DIR="${TMP_ROOT}/bin" \
  NODE_PROC_ROOT="$fake_proc_clean" \
  NODE_SHELL_ROOT="${TMP_ROOT}/empty_root" \
  NODE_TLS_DIR="$mta_only_tls_dir" \
  NODE_LOCKDOWN_FILE="$fake_lockdown" \
  NODE_SEV_GUEST_DEV="${TMP_ROOT}/no-sev-guest" \
  build_attestation_metadata "mta-pin.nodes.elektrine.com" "mta_relay" "false"
)"
spki_att_val="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["measurements"].get("tls_spki_sha256", ""))' "$spki_att_json")"
lockdown_att_val="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["measurements"].get("kernel_lockdown", ""))' "$spki_att_json")"
assert_eq "$expected_spki_sha" "$spki_att_val" \
  "build_attestation_metadata binds tls_spki_sha256 into signed measurements"
assert_eq "confidentiality" "$lockdown_att_val" \
  "build_attestation_metadata binds kernel_lockdown into signed measurements"

# Rotation leaves fresh cert untouched and rotates when threshold exceeds remaining lifetime
rot_tls_dir="${TMP_ROOT}/tls_rotate_test"
NODE_ROLES="mta_relay"
NODE_TLS_DIR="$rot_tls_dir" NODE_TLS_CERT_DAYS=30 ensure_ephemeral_node_tls_cert 1
before_rot_sha="$(_cert_sha256_hex "${rot_tls_dir}/fullchain.pem")"
NODE_TLS_DIR="$rot_tls_dir" NODE_TLS_ROTATE_WITHIN_SECS=864000 NODE_TLS_SKIP_REATTEST=1 \
  NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
  NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  rotate_ephemeral_node_tls_cert_if_needed 0
still_rot_sha="$(_cert_sha256_hex "${rot_tls_dir}/fullchain.pem")"
assert_eq "$before_rot_sha" "$still_rot_sha" \
  "rotate_ephemeral_node_tls_cert_if_needed skips rotation when >10d remaining"

NODE_TLS_DIR="$rot_tls_dir" NODE_TLS_ROTATE_WITHIN_SECS=3000000 NODE_TLS_SKIP_REATTEST=1 \
  NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
  NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  rotate_ephemeral_node_tls_cert_if_needed 0
after_rot_sha="$(_cert_sha256_hex "${rot_tls_dir}/fullchain.pem")"
if [[ -n "$after_rot_sha" && "$after_rot_sha" != "$before_rot_sha" ]]; then
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "rotate_ephemeral_node_tls_cert_if_needed mints fresh cert when expiring within window"
else
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "rotate_ephemeral_node_tls_cert_if_needed did not rotate expiring cert" >&2
fi

# 9g. monarch_oracle + mta_relay allowlists operational Monarch endpoints and blocks /metrics + admin/PSS/DKG paths on :8443
monarch_caddy_dir="${TMP_ROOT}/caddy_monarch_mta"
NODE_ROLES="mta_relay,monarch_oracle"
NODE_ROLE_ENV_DIR="${TMP_ROOT}/role_env_monarch_mta" \
NODE_TLS_DIR="$mta_only_tls_dir" \
NODE_CADDY_SNIPPET_DIR="$monarch_caddy_dir" \
NODE_CONTROL_CADDY_SNIPPET_DIR="$monarch_caddy_dir" \
NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  configure_role_runtime_env
monarch_mta_caddy="$(cat "${monarch_caddy_dir}/node-8443.caddy")"
assert_contains "$monarch_mta_caddy" "/api/v1/blind/eval /api/v1/blind/eval-r255" \
  "monarch_oracle+mta_relay explicitly allowlists blind eval endpoints to 127.0.0.1:18081"
assert_not_contains "$monarch_mta_caddy" "/api/v1/blind/*" \
  "monarch_oracle+mta_relay does not wildcard-proxy /api/v1/blind/*"
assert_contains "$monarch_mta_caddy" "/monarch/status" \
  "monarch_oracle+mta_relay exposes Monarch status at /monarch/status without shadowing MTA /status"
assert_not_contains "$monarch_mta_caddy" "@monarch_paths path /oracle /oracle/* /v1/oracle/* /status" \
  "monarch_oracle+mta_relay preserves /status for mta-outbound"
for denied_path in \
  "/metrics" \
  "/api/v1/blind/r255/pss/*" \
  "/api/v1/frost/unseal" \
  "/api/v1/frost/seal" \
  "/api/v1/frost/dkg/*" \
  "/api/v1/p256/unseal" \
  "/api/v1/p256/seal" \
  "/api/v1/p256/pss/*" \
  "/api/v1/rsa-dkim/unseal" \
  "/api/v1/rsa-dkim/seal"; do
  assert_contains "$monarch_mta_caddy" "$denied_path" \
    "monarch_oracle+mta_relay blocks ${denied_path} on :8443"
done

# 9g2. monarch_oracle alone and kt_witness+monarch_oracle enforce explicit allowlist with default respond 403
for monarch_combo in "monarch_oracle" "kt_witness,monarch_oracle"; do
  combo_slug="${monarch_combo//,/_}"
  combo_dir="${TMP_ROOT}/caddy_${combo_slug}"
  NODE_ROLES="$monarch_combo"
  NODE_ROLE_ENV_DIR="${TMP_ROOT}/role_env_${combo_slug}" \
  NODE_TLS_DIR="$mta_only_tls_dir" \
  NODE_CADDY_SNIPPET_DIR="$combo_dir" \
  NODE_CONTROL_CADDY_SNIPPET_DIR="$combo_dir" \
  NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
  NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
    configure_role_runtime_env
  combo_caddy="$(cat "${combo_dir}/node-8443.caddy")"
  assert_contains "$combo_caddy" "@monarch_denied path /metrics /metrics/*" \
    "${monarch_combo} blocks /metrics on :8443"
  assert_contains "$combo_caddy" "@monarch_paths path /health /status /api/v1/ra/handshake" \
    "${monarch_combo} explicitly allowlists operational Monarch endpoints on :8443"
  assert_contains "$combo_caddy" $'  handle {\n    respond 403\n  }' \
    "${monarch_combo} fails closed with default respond 403 on :8443"
done

# 9h. build_heartbeat_payload reports external NIC rx_bytes/tx_bytes and excludes virtual interfaces
fake_net_dir="${TMP_ROOT}/fake_sys_net"
mkdir -p "${fake_net_dir}/ens18/statistics" "${fake_net_dir}/lo/statistics" "${fake_net_dir}/wg0/statistics"
printf '123456789\n' > "${fake_net_dir}/ens18/statistics/rx_bytes"
printf '987654321\n' > "${fake_net_dir}/ens18/statistics/tx_bytes"
printf '999999999\n' > "${fake_net_dir}/lo/statistics/rx_bytes"
printf '999999999\n' > "${fake_net_dir}/lo/statistics/tx_bytes"
printf '555555555\n' > "${fake_net_dir}/wg0/statistics/rx_bytes"
printf '555555555\n' > "${fake_net_dir}/wg0/statistics/tx_bytes"
hb_bw_json="$(NODE_SYS_CLASS_NET="$fake_net_dir" build_heartbeat_payload "maid_exit")"
hb_bw_compact="$(printf '%s' "$hb_bw_json" | tr -d '[:space:]')"
assert_contains "$hb_bw_compact" '"rx_bytes":123456789' \
  "build_heartbeat_payload includes external NIC rx_bytes and skips lo/wg0"
assert_contains "$hb_bw_compact" '"tx_bytes":987654321' \
  "build_heartbeat_payload includes external NIC tx_bytes and skips lo/wg0"

# 9i. KT witness anti-rollback env vars are validated and forwarded into kt-witness.env
kt_ar_env="${TMP_ROOT}/kt_antirollback_node.env"
kt_ar_digest="$(compute_role_mask_digest "kt_witness" "false")"
cat > "$kt_ar_env" <<EOF
NODE_PUBLIC_ID=nod_ktar0001
NODE_HOSTNAME=kt-ar.nodes.elektrine.com
NODE_ROLES=kt_witness
NODE_RSPAMD_ENABLED=false
NODE_API_KEY=dnk_test_key
NODE_ROLE_MASK_DIGEST=${kt_ar_digest}
ELEKTRINE_API_BASE_URL=https://elektrine.com
KT_WITNESS_LOGS=elektrine.com/kt/v1|AAAA
KT_WITNESS_MIN_TREE_SIZE=elektrine.com/kt/v1=128;elektrine.com/kt/v2=64
KT_WITNESS_REQUIRE_EXISTING_STATE=1
KT_WITNESS_PEER_FLOOR_URLS=http://100.127.250.2:8090/pubkey,https://elektrine.com/kt
KT_WITNESS_REQUIRE_PEER_FLOOR=1
EOF
load_node_env "$kt_ar_env"
kt_ar_role_dir="${TMP_ROOT}/role_env_kt_ar"
NODE_ROLE_ENV_DIR="$kt_ar_role_dir" \
NODE_TLS_DIR="${TMP_ROOT}/tls_kt_ar" \
NODE_CADDY_SNIPPET_DIR="${TMP_ROOT}/caddy_kt_ar" \
NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  configure_role_runtime_env
assert_contains "$(cat "${kt_ar_role_dir}/kt-witness.env")" "KT_WITNESS_MIN_TREE_SIZE=elektrine.com/kt/v1=128;elektrine.com/kt/v2=64" \
  "configure_role_runtime_env forwards multi-log KT_WITNESS_MIN_TREE_SIZE"
assert_contains "$(cat "${kt_ar_role_dir}/kt-witness.env")" "KT_WITNESS_REQUIRE_EXISTING_STATE=1" \
  "configure_role_runtime_env forwards KT_WITNESS_REQUIRE_EXISTING_STATE"
assert_contains "$(cat "${kt_ar_role_dir}/kt-witness.env")" "KT_WITNESS_PEER_FLOOR_URLS=http://100.127.250.2:8090/pubkey,https://elektrine.com/kt" \
  "configure_role_runtime_env forwards validated KT_WITNESS_PEER_FLOOR_URLS"
assert_contains "$(cat "${kt_ar_role_dir}/kt-witness.env")" "KT_WITNESS_REQUIRE_PEER_FLOOR=1" \
  "configure_role_runtime_env forwards KT_WITNESS_REQUIRE_PEER_FLOOR"

kt_ar_bad="${TMP_ROOT}/kt_antirollback_bad.env"
cat > "$kt_ar_bad" <<EOF
NODE_PUBLIC_ID=nod_ktar0002
NODE_HOSTNAME=kt-ar2.nodes.elektrine.com
NODE_ROLES=kt_witness
NODE_RSPAMD_ENABLED=false
NODE_API_KEY=dnk_test_key
NODE_ROLE_MASK_DIGEST=${kt_ar_digest}
ELEKTRINE_API_BASE_URL=https://elektrine.com
KT_WITNESS_PEER_FLOOR_URLS=https://evil.example/pubkey
EOF
if ( load_node_env "$kt_ar_bad" >/dev/null 2>&1 ); then
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "load_node_env accepted untrusted KT_WITNESS_PEER_FLOOR_URLS" >&2
else
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "load_node_env rejects untrusted KT_WITNESS_PEER_FLOOR_URLS"
fi

kt_ar_bad_min="${TMP_ROOT}/kt_antirollback_bad_min.env"
cat > "$kt_ar_bad_min" <<EOF
NODE_PUBLIC_ID=nod_ktar0003
NODE_HOSTNAME=kt-ar3.nodes.elektrine.com
NODE_ROLES=kt_witness
NODE_RSPAMD_ENABLED=false
NODE_API_KEY=dnk_test_key
NODE_ROLE_MASK_DIGEST=${kt_ar_digest}
ELEKTRINE_API_BASE_URL=https://elektrine.com
KT_WITNESS_MIN_TREE_SIZE=10;reboot
EOF
if ( load_node_env "$kt_ar_bad_min" >/dev/null 2>&1 ); then
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "load_node_env accepted shell metacharacter in KT_WITNESS_MIN_TREE_SIZE" >&2
else
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "load_node_env rejects invalid KT_WITNESS_MIN_TREE_SIZE"
fi

# -- Least-privilege caddy-acme.env & raw_vault_dev fallback from mount status ---
iso_digest="$(compute_role_mask_digest "edge_proxy,arblarg_node,social_pds" "false")"
iso_env="${TMP_ROOT}/iso_caddy_nvme.env"
cat > "$iso_env" <<EOF
NODE_PUBLIC_ID=nod_iso0001
NODE_HOSTNAME=iso.nodes.elektrine.com
NODE_ROLES=edge_proxy,arblarg_node,social_pds
NODE_RSPAMD_ENABLED=false
NODE_API_KEY=dnk_iso_key
NODE_ROLE_MASK_DIGEST=${iso_digest}
ELEKTRINE_API_BASE_URL=https://elektrine.com
EDGE_SITE_TOKEN=edge_tok_iso
EDGE_SITE_HMAC_SECRET=hmac_secret_must_stay_out_of_caddy
SOCIAL_PDS_PROFILE_URL=https://maxfieldluke.com
EOF
iso_status="${TMP_ROOT}/mount.status"
printf 'raw_vault_dev=/dev/nvme1n1\nstorage_mode=cmdline-ram-only-with-raw-vault\n' > "$iso_status"
load_node_env "$iso_env"
iso_run_dir="${TMP_ROOT}/run_iso"
iso_role_dir="${iso_run_dir}/role-env"
mkdir -p "$iso_run_dir"
ELEKTRINE_RAW_VAULT_DEV="" \
NODE_RUN_DIR="$iso_run_dir" \
NODE_ROLE_ENV_DIR="$iso_role_dir" \
NODE_UKI_MOUNT_STATUS_FILE="$iso_status" \
NODE_TLS_DIR="${TMP_ROOT}/tls_iso" \
NODE_CADDY_SNIPPET_DIR="${TMP_ROOT}/caddy_iso" \
NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  configure_role_runtime_env
assert_contains "$(cat "${iso_run_dir}/caddy-acme.env")" "EDGE_CONTROL_PLANE_URL=https://elektrine.com" \
  "caddy-acme.env includes EDGE_CONTROL_PLANE_URL"
assert_contains "$(cat "${iso_run_dir}/caddy-acme.env")" "EDGE_SITE_TOKEN=edge_tok_iso" \
  "caddy-acme.env includes EDGE_SITE_TOKEN"
assert_not_contains "$(cat "${iso_run_dir}/caddy-acme.env")" "EDGE_SITE_HMAC_SECRET" \
  "caddy-acme.env excludes EDGE_SITE_HMAC_SECRET"
assert_contains "$(cat "${iso_role_dir}/arblarg.env")" "NODE_RAW_VAULT_DEV=/dev/nvme1n1" \
  "arblarg.env resolves NODE_RAW_VAULT_DEV from mount status file"
assert_contains "$(cat "${iso_role_dir}/social-pds.env")" "NODE_RAW_VAULT_DEV=/dev/nvme1n1" \
  "social-pds.env resolves NODE_RAW_VAULT_DEV from mount status file"
assert_contains "$(cat "${iso_role_dir}/social-pds.env")" "SOCIAL_PDS_PROFILE_URL=https://maxfieldluke.com" \
  "social-pds.env propagates SOCIAL_PDS_PROFILE_URL"

# -- Regression: Caddy handle ordering, OHTTP/MASQUE routing, SEV-SNP flag, mail_bridge WG --
all12_digest="$(compute_role_mask_digest "maid_exit,mta_relay,kt_witness,ohttp_relay,arblarg_node,social_pds,mail_bridge,edge_proxy,maid_entry,monarch_oracle,ap_relay,dns_secondary" "false")"
all12_env="${TMP_ROOT}/all12_reg.env"
cat > "$all12_env" <<EOF
NODE_PUBLIC_ID=nod_reg0001
NODE_HOSTNAME=reg.nodes.elektrine.com
NODE_ROLES=maid_exit,mta_relay,kt_witness,ohttp_relay,arblarg_node,social_pds,mail_bridge,edge_proxy,maid_entry,monarch_oracle,ap_relay,dns_secondary
NODE_RSPAMD_ENABLED=false
NODE_API_KEY=dnk_reg_key
NODE_ROLE_MASK_DIGEST=${all12_digest}
ELEKTRINE_API_BASE_URL=https://elektrine.com
MAIL_BRIDGE_WG_IP=10.200.0.1
EOF
load_node_env "$all12_env"
all12_run_dir="${TMP_ROOT}/run_all12"
all12_role_dir="${all12_run_dir}/role-env"
all12_caddy_dir="${TMP_ROOT}/caddy_all12"
all12_ctrl_dir="${TMP_ROOT}/caddy_ctrl_all12"
fake_sev_guest="${TMP_ROOT}/fake_sev_guest"
touch "$fake_sev_guest"
mkdir -p "$all12_run_dir"
NODE_SEV_GUEST_DEV="$fake_sev_guest" \
NODE_RUN_DIR="$all12_run_dir" \
NODE_ROLE_ENV_DIR="$all12_role_dir" \
NODE_TLS_DIR="${TMP_ROOT}/tls_all12" \
NODE_CADDY_SNIPPET_DIR="$all12_caddy_dir" \
NODE_CONTROL_CADDY_SNIPPET_DIR="$all12_ctrl_dir" \
NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  configure_role_runtime_env

assert_contains "$(cat "${all12_ctrl_dir}/node-8443.caddy")" "handle @monarch_denied {" \
  "node-8443.caddy wraps @monarch_denied in handle block so Caddy evaluates it before catch-all"
assert_contains "$(cat "${all12_caddy_dir}/node-apps.caddy")" "handle @internal_edge {" \
  "node-apps.caddy wraps @internal_edge in handle block so Caddy evaluates it before @edge_control_paths"
assert_contains "$(cat "${all12_caddy_dir}/node-apps.caddy")" "/.well-known/ohttp-gateway" \
  "node-apps.caddy routes /.well-known/ohttp-gateway to elektrine-edge"
assert_contains "$(cat "${all12_caddy_dir}/node-apps.caddy")" "/.well-known/masque/udp/*" \
  "node-apps.caddy routes /.well-known/masque/udp/* to elektrine-edge"
assert_contains "$(cat "${all12_role_dir}/arblarg.env")" "NODE_SEV_SNP_ATTESTED=1" \
  "arblarg.env exports NODE_SEV_SNP_ATTESTED=1 when sev-guest exists"
assert_contains "$(cat "${all12_role_dir}/social-pds.env")" "NODE_SEV_SNP_ATTESTED=1" \
  "social-pds.env exports NODE_SEV_SNP_ATTESTED=1 when sev-guest exists"
assert_contains "$(cat "${all12_role_dir}/ap-relay.env")" "NODE_SEV_SNP_ATTESTED=1" \
  "ap-relay.env exports NODE_SEV_SNP_ATTESTED=1 when sev-guest exists"
assert_contains "$(cat "${all12_role_dir}/mail-bridge.env")" "ELEKTRINE_UI_BIND=10.200.0.1:8080" \
  "mail-bridge.env binds Setup UI to WireGuard IP"
assert_contains "$(cat "${all12_role_dir}/mail-bridge.env")" "NODE_PUBLIC_ID=" \
  "mail-bridge.env exports NODE_PUBLIC_ID for attested sealed lease exchange"
assert_contains "$(cat "${all12_role_dir}/mail-bridge.env")" "ELEKTRINE_IMAP_BIND=10.200.0.1:1143" \
  "mail-bridge.env binds IMAP to WireGuard IP instead of 127.0.0.1"
assert_contains "$(cat "${all12_role_dir}/mail-bridge.env")" "ELEKTRINE_SMTP_BIND=10.200.0.1:1025" \
  "mail-bridge.env binds SMTP to WireGuard IP"
assert_contains "$(cat "${all12_role_dir}/mail-bridge.env")" "ELEKTRINE_WEBDAV_BIND=10.200.0.1:8081" \
  "mail-bridge.env binds DAV to WireGuard IP"
assert_contains "$(cat "${all12_role_dir}/maid.env")" "MAID_WG_ALLOW_TCP_PORTS=1025,1143,8080,8081" \
  "maid.env allowlists mail_bridge TCP ports in maid-node iptables"

bridge_fw="$(render_nftables_rules "maid_exit,mail_bridge" "eth0")"
assert_contains "$bridge_fw" 'iifname "wg*" tcp dport { 1025, 1143, 8080, 8081 } accept' \
  "mail_bridge nftables permits IMAP/SMTP/Setup UI/DAV strictly on wg*"

bad_wg_env="${TMP_ROOT}/bad_bridge_wg.env"
cat > "$bad_wg_env" <<EOF
NODE_PUBLIC_ID=nod_reg0002
NODE_HOSTNAME=reg2.nodes.elektrine.com
NODE_ROLES=maid_exit,mail_bridge
NODE_RSPAMD_ENABLED=false
NODE_API_KEY=dnk_reg_key
NODE_ROLE_MASK_DIGEST=$(compute_role_mask_digest "maid_exit,mail_bridge" "false")
ELEKTRINE_API_BASE_URL=https://elektrine.com
MAIL_BRIDGE_WG_IP=8.8.8.8
EOF
if ( load_node_env "$bad_wg_env" >/dev/null 2>&1 ); then
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "load_node_env accepted non-private MAIL_BRIDGE_WG_IP" >&2
else
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "load_node_env rejects non-private MAIL_BRIDGE_WG_IP"
fi

# Regression: standalone social_pds enables caddy-cache sealing timer and
# restore_node_caddy_cache unseals cached certs using --wrap-key-env after node.env loads.
social_units="$(resolve_role_units "social_pds")"
assert_contains "$social_units" "caddy.service" "standalone social_pds enables caddy.service"
assert_contains "$social_units" "elektrine-edge-seal-caddy-cache.timer" \
  "standalone social_pds enables elektrine-edge-seal-caddy-cache.timer"

caddy_restore_root="${TMP_ROOT}/caddy_restore"
mkdir -p "${caddy_restore_root}/run" "${caddy_restore_root}/caddy"
caddy_restore_env="${caddy_restore_root}/node.env"
printf 'NODE_API_KEY=dnk_caddy_wrap_secret_0123456789\n' > "$caddy_restore_env"
caddy_restore_vault="${caddy_restore_root}/vault.img"
printf 'fake-vault' > "$caddy_restore_vault"
caddy_restore_status="${caddy_restore_root}/mount.status"
printf 'raw_vault_dev=%s\n' "$caddy_restore_vault" > "$caddy_restore_status"
caddy_restore_log="${caddy_restore_root}/uki-seal.args"
mock_seal_bin="${caddy_restore_root}/mock-uki-seal"
cat > "$mock_seal_bin" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" > "${MOCK_SEAL_LOG}"
dest=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest-dir) dest="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ -n "$dest" ]]; then
  mkdir -p "${dest}/run/caddy/certificates/acme-v02"
  printf 'CERT-DATA' > "${dest}/run/caddy/certificates/acme-v02/node.crt"
fi
EOF
chmod +x "$mock_seal_bin"

(
  UKI_MOUNT_STATUS_FILE="$caddy_restore_status"
  NODE_CADDY_DATA_DIR="${caddy_restore_root}/caddy"
  NODE_RUN_DIR="${caddy_restore_root}/run"
  NODE_CADDY_RESTORE_ALLOW_FILE_VAULT=1
  UKI_SEAL_BIN="$mock_seal_bin"
  MOCK_SEAL_LOG="$caddy_restore_log"
  export MOCK_SEAL_LOG
  restore_node_caddy_cache "$caddy_restore_env" >/dev/null
)
assert_contains "$(cat "$caddy_restore_log")" "--domain caddy-cache" \
  "restore_node_caddy_cache unseals caddy-cache domain"
assert_contains "$(cat "$caddy_restore_log")" "--wrap-key-env ${caddy_restore_env}" \
  "restore_node_caddy_cache passes node.env as --wrap-key-env"
assert_eq "CERT-DATA" "$(cat "${caddy_restore_root}/caddy/certificates/acme-v02/node.crt")" \
  "restore_node_caddy_cache restores cached certificates before Caddy starts"

# Regression: enforce_node_apps_state_floor blocks rolled-back NVMe snapshots,
# state hash substitution, and unreachable floor endpoints fail-closed before
# arblarg/social-pds start.
floor_root="${TMP_ROOT}/state_floor"
mkdir -p "${floor_root}/apps" "${floor_root}/run"
printf 'LIVE-STATE' > "${floor_root}/apps/state.json"
printf '5\n' > "${floor_root}/run/node-apps-state.seq"
floor_status="${floor_root}/mount.status"
: > "$floor_status"
mock_floor_seal="${floor_root}/mock-uki-seal"
cat > "$mock_floor_seal" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  node-fetch-state-floor)
    if [[ "${MOCK_FLOOR_FAIL:-0}" == "1" ]]; then
      exit 1
    fi
    printf 'min_seq=%s state_sha256=%s\n' "${MOCK_FLOOR_SEQ:-5}" "${MOCK_FLOOR_SHA:-}"
    ;;
  stage-tree)
    printf 'file_count=1 total_bytes=10 sha256=%s\n' "${MOCK_STAGE_SHA:-}"
    ;;
  *)
    exit 1
    ;;
esac
EOF
chmod +x "$mock_floor_seal"

good_sha="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
bad_sha="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

# 1. Matching seq and hash passes
if (
  NODE_APP_RETENTION="sealed_nvme"
  NODE_ROLES="arblarg_node,social_pds"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_PUBLIC_ID="nod_floor123456"
  NODE_API_KEY="dnk_floor_secret_0123456789"
  UKI_MOUNT_STATUS_FILE="$floor_status"
  NODE_APPS_STATE_SEQ_FILE="${floor_root}/run/node-apps-state.seq"
  NODE_APPS_STATE_DIR="${floor_root}/apps"
  UKI_SEAL_BIN="$mock_floor_seal"
  MOCK_FLOOR_SEQ="5"
  MOCK_FLOOR_SHA="$good_sha"
  MOCK_STAGE_SHA="$good_sha"
  export MOCK_FLOOR_SEQ MOCK_FLOOR_SHA MOCK_STAGE_SHA
  enforce_node_apps_state_floor >/dev/null 2>&1
); then
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "enforce_node_apps_state_floor accepts matching seq and state hash"
else
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "enforce_node_apps_state_floor rejected matching seq and state hash" >&2
fi

# 2. Rolled-back seq (< floor) fails closed and wipes RAM state
if (
  NODE_APP_RETENTION="sealed_nvme"
  NODE_ROLES="arblarg_node,social_pds"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_PUBLIC_ID="nod_floor123456"
  NODE_API_KEY="dnk_floor_secret_0123456789"
  UKI_MOUNT_STATUS_FILE="$floor_status"
  NODE_APPS_STATE_SEQ_FILE="${floor_root}/run/node-apps-state.seq"
  NODE_APPS_STATE_DIR="${floor_root}/apps"
  UKI_SEAL_BIN="$mock_floor_seal"
  MOCK_FLOOR_SEQ="9"
  MOCK_FLOOR_SHA="$good_sha"
  MOCK_STAGE_SHA="$good_sha"
  export MOCK_FLOOR_SEQ MOCK_FLOOR_SHA MOCK_STAGE_SHA
  enforce_node_apps_state_floor >/dev/null 2>&1
); then
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "enforce_node_apps_state_floor accepted rolled-back seq" >&2
else
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "enforce_node_apps_state_floor rejects rolled-back seq fail-closed"
fi
assert_contains "$(cat "$floor_status")" "node_apps_state=ROLLBACK_REJECTED" \
  "enforce_node_apps_state_floor marks ROLLBACK_REJECTED on seq regression"

# 3. Same seq with substituted state hash fails closed
printf 'LIVE-STATE' > "${floor_root}/apps/state.json"
: > "$floor_status"
if (
  NODE_APP_RETENTION="sealed_nvme"
  NODE_ROLES="arblarg_node,social_pds"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_PUBLIC_ID="nod_floor123456"
  NODE_API_KEY="dnk_floor_secret_0123456789"
  UKI_MOUNT_STATUS_FILE="$floor_status"
  NODE_APPS_STATE_SEQ_FILE="${floor_root}/run/node-apps-state.seq"
  NODE_APPS_STATE_DIR="${floor_root}/apps"
  UKI_SEAL_BIN="$mock_floor_seal"
  MOCK_FLOOR_SEQ="5"
  MOCK_FLOOR_SHA="$good_sha"
  MOCK_STAGE_SHA="$bad_sha"
  export MOCK_FLOOR_SEQ MOCK_FLOOR_SHA MOCK_STAGE_SHA
  enforce_node_apps_state_floor >/dev/null 2>&1
); then
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "enforce_node_apps_state_floor accepted mismatched state hash" >&2
else
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "enforce_node_apps_state_floor rejects state hash mismatch fail-closed"
fi
assert_contains "$(cat "$floor_status")" "node_apps_state=STATE_HASH_MISMATCH_REJECTED" \
  "enforce_node_apps_state_floor marks STATE_HASH_MISMATCH_REJECTED on hash tamper"

# 4. Unreachable floor endpoint fails closed
printf 'LIVE-STATE' > "${floor_root}/apps/state.json"
: > "$floor_status"
if (
  NODE_APP_RETENTION="sealed_nvme"
  NODE_ROLES="arblarg_node,social_pds"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_PUBLIC_ID="nod_floor123456"
  NODE_API_KEY="dnk_floor_secret_0123456789"
  UKI_MOUNT_STATUS_FILE="$floor_status"
  NODE_APPS_STATE_SEQ_FILE="${floor_root}/run/node-apps-state.seq"
  NODE_APPS_STATE_DIR="${floor_root}/apps"
  UKI_SEAL_BIN="$mock_floor_seal"
  MOCK_FLOOR_FAIL="1"
  export MOCK_FLOOR_FAIL
  enforce_node_apps_state_floor >/dev/null 2>&1
); then
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "enforce_node_apps_state_floor accepted unreachable floor" >&2
else
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "enforce_node_apps_state_floor fails closed when floor endpoint is unreachable"
fi
assert_contains "$(cat "$floor_status")" "node_apps_state=FLOOR_UNREACHABLE_REJECTED" \
  "enforce_node_apps_state_floor marks FLOOR_UNREACHABLE_REJECTED when offline"

# 5. mail_bridge-only node enforces state floor even without arblarg_node/social_pds
#    and authenticates with the derived state_floor subkey (never master NODE_API_KEY).
printf 'LIVE-STATE' > "${floor_root}/apps/state.json"
: > "$floor_status"
floor_arg_log="${floor_root}/floor.args"
: > "$floor_arg_log"
mock_floor_seal_audit="${floor_root}/mock-uki-seal-audit"
cat > "$mock_floor_seal_audit" <<EOF
#!/usr/bin/env bash
printf 'token=%s args=%s\n' "\${NODE_HTTP_BEARER_TOKEN:-}" "\$*" >> "${floor_arg_log}"
case "\${1:-}" in
  node-fetch-state-floor)
    printf 'min_seq=%s state_sha256=%s\n' "\${MOCK_FLOOR_SEQ:-5}" "\${MOCK_FLOOR_SHA:-}"
    ;;
  stage-tree)
    printf 'file_count=1 total_bytes=10 sha256=%s\n' "\${MOCK_STAGE_SHA:-}"
    ;;
  *)
    exit 1
    ;;
esac
EOF
chmod +x "$mock_floor_seal_audit"

if (
  NODE_APP_RETENTION=""
  NODE_ROLES="mail_bridge"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_PUBLIC_ID="nod_bridgefloor1"
  NODE_API_KEY="dnk_floor_secret_0123456789"
  UKI_MOUNT_STATUS_FILE="$floor_status"
  NODE_APPS_STATE_SEQ_FILE="${floor_root}/run/node-apps-state.seq"
  NODE_APPS_STATE_DIR="${floor_root}/apps"
  UKI_SEAL_BIN="$mock_floor_seal_audit"
  MOCK_FLOOR_SEQ="9"
  MOCK_FLOOR_SHA="$good_sha"
  MOCK_STAGE_SHA="$good_sha"
  export MOCK_FLOOR_SEQ MOCK_FLOOR_SHA MOCK_STAGE_SHA
  enforce_node_apps_state_floor >/dev/null 2>&1
); then
  FAIL_COUNT=$(( FAIL_COUNT + 1 ))
  printf 'FAIL: %s\n' "enforce_node_apps_state_floor skipped mail_bridge-only node" >&2
else
  PASS_COUNT=$(( PASS_COUNT + 1 ))
  printf 'PASS: %s\n' "enforce_node_apps_state_floor enforces rollback protection for mail_bridge-only nodes"
fi
assert_contains "$(cat "$floor_status")" "node_apps_state=ROLLBACK_REJECTED" \
  "enforce_node_apps_state_floor marks ROLLBACK_REJECTED for mail_bridge-only node"
expected_floor_subkey="$(_derive_role_token "dnk_floor_secret_0123456789" "state_floor")"
assert_contains "$(cat "$floor_arg_log")" "token=${expected_floor_subkey}" \
  "enforce_node_apps_state_floor authenticates with derived state_floor subkey"
assert_not_contains "$(cat "$floor_arg_log")" "dnk_floor_secret_0123456789" \
  "enforce_node_apps_state_floor never passes raw master NODE_API_KEY"

# 6. Role-scoped subkey isolation across co-hosted app daemons
isolated_master="master_isolation_key_9876543210"
iso_roles="mta_relay,maid_exit,arblarg_node,social_pds,ap_relay,dns_secondary,edge_proxy,monarch_oracle,mail_bridge"
iso_digest="$(compute_role_mask_digest "$iso_roles" "false")"
iso_env="${TMP_ROOT}/iso-roles.env"
cat > "$iso_env" <<EOF
NODE_PUBLIC_ID=nod_iso999999
NODE_HOSTNAME=iso.nodes.elektrine.com
NODE_ROLES=${iso_roles}
NODE_RSPAMD_ENABLED=false
NODE_ROLE_MASK_DIGEST=${iso_digest}
NODE_API_KEY=${isolated_master}
ELEKTRINE_API_BASE_URL=https://elektrine.com
EOF
load_node_env "$iso_env"
NODE_ROLE_ENV_DIR="${TMP_ROOT}/iso-role-env" \
NODE_TLS_DIR="${TMP_ROOT}/iso-tls" \
NODE_CADDY_SNIPPET_DIR="${TMP_ROOT}/iso-caddy" \
NODE_SYNCED_TLS_CERT="${TMP_ROOT}/nonexistent/fullchain.pem" \
NODE_SYNCED_TLS_KEY="${TMP_ROOT}/nonexistent/privkey.pem" \
  configure_role_runtime_env
for envf in "${TMP_ROOT}/iso-role-env"/*.env; do
  assert_not_contains "$(cat "$envf")" "$isolated_master" \
    "role env $(basename "$envf") must never contain raw master NODE_API_KEY"
done
assert_contains "$(cat "${TMP_ROOT}/iso-role-env/arblarg.env")" "ARBLARG_ADMIN_TOKEN=$(_derive_role_token "$isolated_master" "arblarg_node")" \
  "arblarg.env uses arblarg_node derived subkey"
assert_contains "$(cat "${TMP_ROOT}/iso-role-env/social-pds.env")" "SOCIAL_PDS_ADMIN_TOKEN=$(_derive_role_token "$isolated_master" "social_pds")" \
  "social-pds.env uses social_pds derived subkey"
assert_contains "$(cat "${TMP_ROOT}/iso-role-env/ap-relay.env")" "AP_RELAY_TOKEN=$(_derive_role_token "$isolated_master" "ap_relay")" \
  "ap-relay.env uses ap_relay derived subkey"
assert_contains "$(cat "${TMP_ROOT}/iso-role-env/dns-mirror.env")" "DNS_MIRROR_API_KEY=$(_derive_role_token "$isolated_master" "dns_secondary")" \
  "dns-mirror.env uses dns_secondary derived subkey"
assert_contains "$(cat "${TMP_ROOT}/iso-role-env/edge.env")" "EDGE_SITE_TOKEN=$(_derive_role_token "$isolated_master" "edge_proxy")" \
  "edge.env fallback uses edge_proxy derived subkey"
assert_contains "$(cat "${TMP_ROOT}/iso-role-env/monarch.env")" "MONARCH_ORACLE_API_KEY=$(_derive_role_token "$isolated_master" "monarch_oracle")" \
  "monarch.env uses monarch_oracle derived subkey"
assert_contains "$(cat "${TMP_ROOT}/iso-role-env/mail-bridge.env")" "NODE_API_KEY=$(_derive_role_token "$isolated_master" "mail_bridge")" \
  "mail-bridge.env uses mail_bridge derived subkey"

# Regression: mail_bridge enables node-apps sealing units, load_node_env accepts
# EDGE_CADDY_CACHE_WRAP_KEY + NODE_APPS_STATE_WRAP_KEY + NODE_THEME_B64, and
# restore_node_apps_state unseals deferred upgrade-wrap vaults using node.env.
bridge_units="$(resolve_role_units "maid_exit,mail_bridge" "false")"
assert_contains "$bridge_units" "elektrine-seal-node-apps-state.timer" "mail_bridge enables node-apps periodic sealer"
assert_contains "$bridge_units" "elektrine-seal-node-apps-shutdown.service" "mail_bridge enables node-apps shutdown sealer"

wrap_env_file="${TMP_ROOT}/wrap_node.env"
wrap_digest="$(compute_role_mask_digest "arblarg_node,social_pds" "false")"
cat > "$wrap_env_file" <<EOF
NODE_PUBLIC_ID=nod_wrap123456
NODE_HOSTNAME=wrap01.nodes.elektrine.net
NODE_ROLES=arblarg_node,social_pds
NODE_RSPAMD_ENABLED=false
NODE_ROLE_MASK_DIGEST=${wrap_digest}
NODE_API_KEY=dnk_wrap_secret_0123456789
ELEKTRINE_API_BASE_URL=https://elektrine.com
EDGE_CADDY_CACHE_WRAP_KEY=caddy_wrap_secret_0123456789abcdef
NODE_APPS_STATE_WRAP_KEY=apps_wrap_secret_0123456789abcdef
NODE_THEME_B64=eyJ0aXRsZSI6IlImRCJ9
EOF
chmod 0600 "$wrap_env_file"
(
  UKI_SEAL_BIN="/nonexistent"
  load_node_env "$wrap_env_file"
  [[ "$EDGE_CADDY_CACHE_WRAP_KEY" == "caddy_wrap_secret_0123456789abcdef" ]]
  [[ "$NODE_APPS_STATE_WRAP_KEY" == "apps_wrap_secret_0123456789abcdef" ]]
  [[ "$NODE_THEME_B64" == "eyJ0aXRsZSI6IlImRCJ9" ]]
)
assert_eq "$?" "0" "load_node_env accepts EDGE_CADDY_CACHE_WRAP_KEY, NODE_APPS_STATE_WRAP_KEY, and NODE_THEME_B64"

apps_restore_root="${TMP_ROOT}/apps_restore_test"
mkdir -p "${apps_restore_root}/run" "${apps_restore_root}/apps"
apps_restore_vault="${apps_restore_root}/raw.img"
printf 'ELKRAW01' > "$apps_restore_vault"
apps_restore_status="${apps_restore_root}/mount.status"
printf 'raw_vault_dev=%s\nnode_apps_state=deferred-awaiting-node-env\n' "$apps_restore_vault" > "$apps_restore_status"
apps_restore_cmdline="${apps_restore_root}/cmdline"
printf 'console=ttyS0 elektrine.node_apps_min_seq=7\n' > "$apps_restore_cmdline"
apps_restore_log="${apps_restore_root}/seal.calls"
mock_apps_seal="${apps_restore_root}/mock-uki-seal"
cat > "$mock_apps_seal" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$MOCK_APPS_LOG"
dst=""
seqf=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest-dir) dst="$2"; shift 2 ;;
    --seq-file) seqf="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "${dst}/var/lib/elektrine-node-apps/social-pds"
printf '{"restored":true}' > "${dst}/var/lib/elektrine-node-apps/social-pds/state.json"
printf '7\n' > "$seqf"
EOF
chmod 0755 "$mock_apps_seal"
(
  NODE_RUN_DIR="${apps_restore_root}/run"
  NODE_APPS_STATE_DIR="${apps_restore_root}/apps"
  NODE_APPS_STATE_SEQ_FILE="${apps_restore_root}/run/node-apps-state.seq"
  UKI_MOUNT_STATUS_FILE="$apps_restore_status"
  UKI_CMDLINE_FILE="$apps_restore_cmdline"
  NODE_APPS_RESTORE_ALLOW_FILE_VAULT=1
  UKI_SEAL_BIN="$mock_apps_seal"
  MOCK_APPS_LOG="$apps_restore_log"
  export MOCK_APPS_LOG
  restore_node_apps_state "$wrap_env_file" >/dev/null
)
assert_eq "$?" "0" "restore_node_apps_state unseals deferred upgrade-wrap node-apps-state"
assert_contains "$(cat "$apps_restore_log")" "--domain node-apps-state" "restore_node_apps_state targets node-apps-state domain"
assert_contains "$(cat "$apps_restore_log")" "--wrap-key-env ${wrap_env_file}" "restore_node_apps_state passes node.env as --wrap-key-env"
assert_contains "$(cat "$apps_restore_log")" "--min-seq 7" "restore_node_apps_state enforces cmdline elektrine.node_apps_min_seq"
assert_eq "$(cat "${apps_restore_root}/apps/social-pds/state.json")" '{"restored":true}' "restore_node_apps_state populates apps directory"

# -- NODE_IPV6 & NODE_IPV6_PREFIX validation ----------------------------------
v6_env_file="${TMP_ROOT}/v6_node.env"
v6_digest="$(compute_role_mask_digest "edge_proxy" "false")"
cat > "$v6_env_file" <<EOF
NODE_PUBLIC_ID=nod_ipv601
NODE_HOSTNAME=ipv601.nodes.elektrine.net
NODE_ROLES=edge_proxy
NODE_ROLE_MASK_DIGEST=${v6_digest}
NODE_API_KEY=key_v6
NODE_IPV6=2602:F41C:0:775::1
NODE_IPV6_PREFIX=2602:F41C:0:775::/64
EOF
( load_node_env "$v6_env_file" && [[ "$NODE_IPV6" == "2602:f41c:0:775::1" && "$NODE_IPV6_PREFIX" == "2602:f41c:0:775::/64" ]] )
assert_eq "$?" "0" "load_node_env accepts and normalizes public NODE_IPV6 and NODE_IPV6_PREFIX"

bad_v6_env="${TMP_ROOT}/bad_v6_node.env"
cat > "$bad_v6_env" <<EOF
NODE_PUBLIC_ID=nod_ipv602
NODE_HOSTNAME=ipv602.nodes.elektrine.net
NODE_ROLES=edge_proxy
NODE_ROLE_MASK_DIGEST=${v6_digest}
NODE_API_KEY=key_v6
NODE_IPV6=fe80::1
EOF
bad_v6_rc=0
( load_node_env "$bad_v6_env" >/dev/null 2>&1 ) || bad_v6_rc=$?
assert_eq "$([[ "$bad_v6_rc" -ne 0 ]] && echo rejected || echo accepted)" "rejected" "load_node_env rejects link-local NODE_IPV6"

# Verify configure_node_ipv6 assigns static IPv6 + Servury /48::1 or fe80::1 default route when RA route is absent.
v6_mock_bin="${TMP_ROOT}/v6_mock_bin"
v6_ip_log="${TMP_ROOT}/v6_ip.log"
mkdir -p "$v6_mock_bin"
cat > "${v6_mock_bin}/ip" <<EOF
#!/usr/bin/env bash
echo "\$*" >> "${v6_ip_log}"
if [[ "\$1 \$2 \$3" == "-6 addr show" ]]; then
  exit 0
fi
if [[ "\$1 \$2 \$3" == "-6 route show" ]]; then
  exit 0
fi
if [[ "\$1 \$2 \$3" == "-6 neigh show" ]]; then
  exit 0
fi
exit 0
EOF
cat > "${v6_mock_bin}/ping" <<'EOF'
#!/usr/bin/env bash
for arg in "$@"; do
  if [[ "$arg" == "2602:f41c:0::1" ]]; then
    exit 0
  fi
done
exit 1
EOF
chmod 0755 "${v6_mock_bin}/ip" "${v6_mock_bin}/ping"
(
  PATH="${v6_mock_bin}:${PATH}"
  NODE_PUBLIC_IFACE="eth0"
  NODE_IPV6="2602:f41c:0:775::1"
  NODE_IPV6_PREFIX="2602:f41c:0:775::/64"
  configure_node_ipv6 >/dev/null
)
assert_contains "$(cat "$v6_ip_log")" "-6 addr replace 2602:f41c:0:775::1/64 dev eth0 nodad" "configure_node_ipv6 adds static IPv6 address with nodad"
assert_contains "$(cat "$v6_ip_log")" "-6 route replace default via 2602:f41c:0::1 dev eth0 onlink" "configure_node_ipv6 selects reachable /48::1 IPv6 gateway"

# -- C5 Regression: edge_proxy / COOP_EDGE generates ephemeral TLS cert & SPKI pin --
coop_tls_dir="${TMP_ROOT}/coop_edge_tls"
coop_env_dir="${TMP_ROOT}/coop_edge_role_env"
coop_caddy_dir="${TMP_ROOT}/coop_edge_caddy"
coop_run_dir="${TMP_ROOT}/coop_edge_run"
mkdir -p "$coop_run_dir"
NODE_ROLES="edge_proxy"
NODE_PUBLIC_ID="nod_coop0001"
NODE_HOSTNAME="coop01.nodes.elektrine.com"
NODE_API_KEY="dnk_coop_edge_secret_0123456789"
NODE_WEBHOOK_SECRET=""
NODE_CUSTOM_DOMAIN=""
ARBLARG_DOMAIN=""
SOCIAL_PDS_DOMAIN=""
EDGE_SITE_TOKEN="ess_coop_edge_tok"
ELEKTRINE_API_BASE_URL="https://elektrine.com"
NODE_ROLE_ENV_DIR="$coop_env_dir" \
NODE_TLS_DIR="$coop_tls_dir" \
NODE_CADDY_SNIPPET_DIR="$coop_caddy_dir" \
NODE_RUN_DIR="$coop_run_dir" \
  configure_role_runtime_env
assert_eq "yes" "$( [[ -s "${coop_tls_dir}/fullchain.pem" && -s "${coop_tls_dir}/privkey.pem" ]] && echo yes || echo no )" \
  "C5: edge_proxy without mta/kt/monarch mints ephemeral TLS cert"
expected_coop_spki="$(_cert_spki_sha256_hex "${coop_tls_dir}/fullchain.pem")"
assert_neq "" "$expected_coop_spki" "C5: edge_proxy ephemeral cert has non-empty SPKI SHA-256"
assert_eq "$expected_coop_spki" "$NODE_TLS_SPKI_SHA256" \
  "C5: configure_role_runtime_env populates NODE_TLS_SPKI_SHA256 for edge_proxy"
coop_att_json="$(
  NODE_ATTEST_KEY_PEM="${TMP_ROOT}/coop-attest-ed25519.pem" \
  NODE_BOOT_ID="test-boot-coop-001" \
  NODE_KERNEL_RELEASE="6.12.0-elektrine-node-uki" \
  NODE_BIN_DIR="${TMP_ROOT}/bin" \
  NODE_PROC_ROOT="$fake_proc_clean" \
  NODE_SHELL_ROOT="${TMP_ROOT}/empty_root" \
  NODE_TLS_DIR="$coop_tls_dir" \
  NODE_TLS_CERT_SHA256="$NODE_TLS_CERT_SHA256" \
  NODE_TLS_SPKI_SHA256="$NODE_TLS_SPKI_SHA256" \
  NODE_SEV_GUEST_DEV="${TMP_ROOT}/no-sev-guest" \
  build_attestation_metadata "coop01.nodes.elektrine.com" "edge_proxy" "false"
)"
coop_att_spki="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["measurements"].get("tls_spki_sha256", ""))' "$coop_att_json")"
assert_eq "$expected_coop_spki" "$coop_att_spki" \
  "C5: edge_proxy attestation binds tls_spki_sha256 without mta_relay/kt_witness/monarch_oracle"

# -- H9 Regression: persistent node seals node.env to ELKRAW01 secrets & recovers on HTTP 401 --
h9_root="${TMP_ROOT}/h9_reboot"
mkdir -p "${h9_root}/run" "${h9_root}/sealed_store"
h9_vault="${h9_root}/raw-vault.img"
printf 'ELKRAW01' > "$h9_vault"
h9_status="${h9_root}/mount.status"
printf 'raw_vault_dev=%s\nstorage_mode=cmdline-ram-only-with-raw-vault\n' "$h9_vault" > "$h9_status"
h9_ram_status="${h9_root}/mount-ram.status"
printf 'storage_mode=cmdline-ram-only\n' > "$h9_ram_status"
h9_cmdline="${h9_root}/cmdline"
printf 'console=ttyS0 elektrine.node_id=nod_a9b0071234 elektrine.control_plane=http://127.0.0.1:18080 elektrine.bootstrap_nonce=nonce_h9_consumed_12345 elektrine.init_raw_vault=1\n' > "$h9_cmdline"
h9_digest="$(compute_role_mask_digest "monarch_oracle" "false")"
h9_valid_env="${h9_root}/valid_node.env"
cat > "$h9_valid_env" <<EOF
NODE_PUBLIC_ID=nod_a9b0071234
NODE_HOSTNAME=h9.nodes.elektrine.com
NODE_ROLES=monarch_oracle
NODE_RSPAMD_ENABLED=false
NODE_ROLE_MASK_DIGEST=${h9_digest}
NODE_API_KEY=dnk_h9_secret_key_0123456789
ELEKTRINE_API_BASE_URL=https://elektrine.com
EOF
h9_calls="${h9_root}/seal.calls"
h9_mock_seal="${h9_root}/mock-uki-seal"
cat > "$h9_mock_seal" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cmd="\$1"; shift
echo "\$cmd \$*" >> "${h9_calls}"
case "\$cmd" in
  node-attested-bootstrap)
    if [[ "\${H9_BOOT_MODE:-ok}" == "401" ]]; then
      echo "attested bootstrap HTTP 401" >&2
      exit 2
    elif [[ "\${H9_BOOT_MODE:-ok}" == "403" ]]; then
      echo "attested bootstrap HTTP 403" >&2
      exit 2
    fi
    cat "${h9_valid_env}"
    ;;
  node-verify-env)
    inp=""
    while [[ \$# -gt 0 ]]; do
      case "\$1" in
        --input) inp="\$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    grep -q '^NODE_PUBLIC_ID=' "\$inp"
    ;;
  raw-seal)
    domain=""; src=""
    while [[ \$# -gt 0 ]]; do
      case "\$1" in
        --domain) domain="\$2"; shift 2 ;;
        --src-dir) src="\$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    if [[ "\$domain" == "secrets" && -f "\${src}/run/elektrine/node.env" ]]; then
      cp "\${src}/run/elektrine/node.env" "${h9_root}/sealed_store/node.env"
      exit 0
    fi
    exit 1
    ;;
  raw-unseal)
    domain=""; dst=""; seqf=""
    while [[ \$# -gt 0 ]]; do
      case "\$1" in
        --domain) domain="\$2"; shift 2 ;;
        --dest-dir) dst="\$2"; shift 2 ;;
        --seq-file) seqf="\$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    if [[ "\$domain" == "secrets" && -f "${h9_root}/sealed_store/node.env" ]]; then
      mkdir -p "\${dst}/run/elektrine"
      cp "${h9_root}/sealed_store/node.env" "\${dst}/run/elektrine/node.env"
      [[ -n "\$seqf" ]] && printf '1\n' > "\$seqf"
      exit 0
    fi
    exit 1
    ;;
  *)
    exit 1
    ;;
esac
EOF
chmod 0755 "$h9_mock_seal"

# 1. Pure RAM-only node NEVER seals node.env to disk and fails closed on HTTP 401
h9_ram_env="${h9_root}/ram-node.env"
: > "$h9_calls"
(
  UKI_SEAL_BIN="$h9_mock_seal"
  UKI_MOUNT_STATUS_FILE="$h9_ram_status"
  NODE_RUN_DIR="${h9_root}/run"
  NODE_ENV_SEAL_ALLOW_FILE_VAULT=1
  NODE_SEV_SNP_REPORT_CMD="true"
  NODE_BOOTSTRAP_MAX_ATTEMPTS=1
  H9_BOOT_MODE="ok"
  export H9_BOOT_MODE
  bootstrap_node_env_from_cmdline "$h9_ram_env" "$h9_cmdline" >/dev/null
)
assert_not_contains "$(cat "$h9_calls")" "raw-seal" \
  "H9: RAM-only node never calls raw-seal for node.env"
assert_eq "missing" "$( [[ -e "${h9_root}/sealed_store/node.env" ]] && echo exists || echo missing )" \
  "H9: RAM-only node preserves 100% zero-persistence"

# 2. Persistent sealed-NVMe node seals node.env on first boot
h9_persist_env="${h9_root}/persist-node.env"
: > "$h9_calls"
(
  UKI_SEAL_BIN="$h9_mock_seal"
  UKI_MOUNT_STATUS_FILE="$h9_status"
  NODE_RUN_DIR="${h9_root}/run"
  NODE_ENV_SEAL_ALLOW_FILE_VAULT=1
  NODE_SEV_SNP_REPORT_CMD="true"
  NODE_BOOTSTRAP_MAX_ATTEMPTS=1
  H9_BOOT_MODE="ok"
  export H9_BOOT_MODE
  bootstrap_node_env_from_cmdline "$h9_persist_env" "$h9_cmdline" >/dev/null
)
assert_contains "$(cat "$h9_calls")" "raw-seal --device ${h9_vault} --domain secrets" \
  "H9: persistent node seals verified node.env into ELKRAW01 secrets slot"
assert_eq "yes" "$( [[ -s "${h9_root}/sealed_store/node.env" ]] && echo yes || echo no )" \
  "H9: sealed secrets slot received node.env"

# 3. Autonomous reboot with consumed nonce (HTTP 401, rc=2) unseals and verifies node.env
h9_reboot_env="${h9_root}/reboot-node.env"
: > "$h9_calls"
(
  UKI_SEAL_BIN="$h9_mock_seal"
  UKI_MOUNT_STATUS_FILE="$h9_status"
  NODE_RUN_DIR="${h9_root}/run"
  NODE_ENV_SEAL_ALLOW_FILE_VAULT=1
  NODE_SEV_SNP_REPORT_CMD="true"
  NODE_BOOTSTRAP_MAX_ATTEMPTS=1
  H9_BOOT_MODE="401"
  export H9_BOOT_MODE
  bootstrap_node_env_from_cmdline "$h9_reboot_env" "$h9_cmdline" >/dev/null
)
assert_contains "$(cat "$h9_calls")" "raw-unseal --device ${h9_vault} --domain secrets" \
  "H9: HTTP 401 on reboot triggers ELKRAW01 secrets unseal"
assert_contains "$(cat "$h9_calls")" "node-verify-env --input" \
  "H9: unsealed node.env is verified with uki-seal node-verify-env"
assert_contains "$(cat "$h9_reboot_env")" "NODE_PUBLIC_ID=nod_a9b0071234" \
  "H9: autonomous reboot restores verified node.env"

# 3b. Pure RAM-only node fails closed on HTTP 401 (no disk recovery)
h9_ram_401_env="${h9_root}/ram-401.env"
assert_fails "H9: RAM-only node fails closed on HTTP 401 without unsealing disk" \
  env UKI_SEAL_BIN="$h9_mock_seal" UKI_MOUNT_STATUS_FILE="$h9_ram_status" NODE_RUN_DIR="${h9_root}/run" NODE_ENV_SEAL_ALLOW_FILE_VAULT=1 NODE_SEV_SNP_REPORT_CMD="true" NODE_BOOTSTRAP_MAX_ATTEMPTS=1 H9_BOOT_MODE="401" \
  bash -c 'NODE_BOOTSTRAP_LIB_ONLY=1 source "$1"; bootstrap_node_env_from_cmdline "$2" "$3"' _ "$BOOTSTRAP_SH" "$h9_ram_401_env" "$h9_cmdline"
assert_eq "missing" "$( [[ -e "$h9_ram_401_env" ]] && echo exists || echo missing )" \
  "H9: RAM-only HTTP 401 leaves no node.env file"

# 4. HTTP 403 (unpinned measurement) must NOT fall back to sealed node.env
h9_403_env="${h9_root}/reboot-403.env"
assert_fails "H9: HTTP 403 fails closed without falling back to sealed node.env" \
  env UKI_SEAL_BIN="$h9_mock_seal" UKI_MOUNT_STATUS_FILE="$h9_status" NODE_RUN_DIR="${h9_root}/run" NODE_ENV_SEAL_ALLOW_FILE_VAULT=1 NODE_SEV_SNP_REPORT_CMD="true" NODE_BOOTSTRAP_MAX_ATTEMPTS=1 H9_BOOT_MODE="403" \
  bash -c 'NODE_BOOTSTRAP_LIB_ONLY=1 source "$1"; bootstrap_node_env_from_cmdline "$2" "$3"' _ "$BOOTSTRAP_SH" "$h9_403_env" "$h9_cmdline"
assert_eq "missing" "$( [[ -e "$h9_403_env" ]] && echo exists || echo missing )" \
  "H9: HTTP 403 leaves no node.env file"

# -- H10 Regression: root-staged SEV-SNP reports for node apps without exposing /dev/sev-guest --
h10_root="${TMP_ROOT}/h10_reports"
mkdir -p "${h10_root}/run" "${h10_root}/role-env" "${h10_root}/caddy"
h10_log="${h10_root}/report.calls"
h10_mock_seal="${h10_root}/mock-uki-seal"
cat > "$h10_mock_seal" <<EOF
#!/usr/bin/env bash
set -euo pipefail
cmd="\$1"; shift
if [[ "\$cmd" == "node-app-report" ]]; then
  printf '%s|%s\n' "\$1" "\$2" >> "${h10_log}"
  printf 'REPORT-BYTES' > "\$2"
  exit 0
fi
exit 1
EOF
chmod 0755 "$h10_mock_seal"
(
  NODE_ROLES="arblarg_node,social_pds,ap_relay"
  NODE_PUBLIC_ID="nod_h10test01"
  NODE_HOSTNAME="h10.nodes.elektrine.net"
  NODE_CUSTOM_DOMAIN="app.h10.example"
  ARBLARG_DOMAIN="chat.h10.example"
  SOCIAL_PDS_DOMAIN="social.h10.example"
  NODE_API_KEY="dnk_h10_secret_key_0123456789"
  ELEKTRINE_API_BASE_URL="https://elektrine.com"
  NODE_RUN_DIR="${h10_root}/run"
  NODE_ROLE_ENV_DIR="${h10_root}/role-env"
  NODE_CADDY_SNIPPET_DIR="${h10_root}/caddy"
  NODE_APP_REPORT_ALLOW_MOCK=1
  UKI_SEAL_BIN="$h10_mock_seal"
  configure_role_runtime_env
)
assert_contains "$(cat "$h10_log")" "elektrine-arblarg-v1:chat.h10.example|${h10_root}/run/arblarg-sev-snp.report" \
  "H10: root stages SEV-SNP report for arblarg_node with exact binding"
assert_contains "$(cat "$h10_log")" "elektrine-social-pds-v1:social.h10.example|${h10_root}/run/social-pds-sev-snp.report" \
  "H10: root stages SEV-SNP report for social_pds with exact binding"
assert_contains "$(cat "$h10_log")" "elektrine-ap-relay-v1:h10.nodes.elektrine.net|${h10_root}/run/ap-relay-sev-snp.report" \
  "H10: root stages SEV-SNP report for ap_relay with exact binding"
assert_contains "$(cat "${h10_root}/role-env/arblarg.env")" "NODE_SEV_SNP_REPORT_FILE=${h10_root}/run/arblarg-sev-snp.report" \
  "H10: arblarg.env exports NODE_SEV_SNP_REPORT_FILE"
assert_contains "$(cat "${h10_root}/role-env/social-pds.env")" "NODE_SEV_SNP_REPORT_FILE=${h10_root}/run/social-pds-sev-snp.report" \
  "H10: social-pds.env exports NODE_SEV_SNP_REPORT_FILE"
assert_contains "$(cat "${h10_root}/role-env/ap-relay.env")" "NODE_SEV_SNP_REPORT_FILE=${h10_root}/run/ap-relay-sev-snp.report" \
  "H10: ap-relay.env exports NODE_SEV_SNP_REPORT_FILE"
assert_eq "0444" \
  "$(python3 -c 'import os,stat,sys; print(f"{stat.S_IMODE(os.stat(sys.argv[1]).st_mode):04o}")' "${h10_root}/run/arblarg-sev-snp.report")" \
  "H10: staged SEV-SNP report is mode 0444 readable by UID 10001"

# -- H8 & M9 Static Regression Checks on deploy/uki/build-rootfs.sh --
BUILD_ROOTFS_SH="${REPO_ROOT}/deploy/uki/build-rootfs.sh"
python3 - "$BUILD_ROOTFS_SH" <<'PY'
import re, sys

src = open(sys.argv[1], "r", encoding="utf-8").read()

# H8: none of the 5 role units started by elektrine-node-bootstrap may list
# elektrine-node-bootstrap.service in After= (avoids circular boot deadlock).
for unit in (
    "elektrine-dns-mirror.service",
    "elektrine-arblarg-node.service",
    "elektrine-social-pds.service",
    "elektrine-ap-relay.service",
    "elektrine-mail-bridge.service",
):
    m = re.search(
        rf'cat > "\$\{{ROOTFS\}}/etc/systemd/system/{re.escape(unit)}" <<\'EOF\'\n(.*?)\nEOF',
        src,
        re.S,
    )
    assert m, f"missing {unit}"
    body = m.group(1)
    after_lines = [ln for ln in body.splitlines() if ln.startswith("After=")]
    assert after_lines, f"{unit} missing After="
    for ln in after_lines:
        assert "elektrine-node-bootstrap.service" not in ln, f"{unit} circular After=: {ln}"
        assert "network-online.target" in ln and "elektrine-nts-sync.service" in ln, f"{unit} missing NTS/network ordering: {ln}"

# M9: elektrine-edge-seal-caddy-cache must run export-acme-leaf and MX STARTTLS
# promotion BEFORE the raw_vault_dev guard so RAM-only nodes still run both.
m_seal = re.search(
    r'cat > "\$\{ROOTFS\}/usr/local/sbin/elektrine-edge-seal-caddy-cache" <<\'EOF\'\n(.*?)\nEOF',
    src,
    re.S,
)
assert m_seal, "missing elektrine-edge-seal-caddy-cache"
seal_body = m_seal.group(1)
pos_export = seal_body.find("export-acme-leaf")
pos_mx = seal_body.find("/run/elektrine/mx-tls/fullchain.pem")
pos_guard = seal_body.find('[[ -c /dev/sev-guest && -n "$raw_vault_dev" && -b "$raw_vault_dev" ]] || exit 0')
pos_raw_seal = seal_body.find("raw-seal --device")
assert pos_export != -1 and pos_mx != -1 and pos_guard != -1 and pos_raw_seal != -1, (pos_export, pos_mx, pos_guard, pos_raw_seal)
assert pos_export < pos_guard < pos_raw_seal, "M9: export-acme-leaf must run before raw_vault_dev guard"
assert pos_mx < pos_guard < pos_raw_seal, "M9: MX STARTTLS promotion must run before raw_vault_dev guard"
PY
pass "H8 & M9: build-rootfs.sh removes circular After=elektrine-node-bootstrap.service on 5 role units and runs ACME leaf export + MX STARTTLS promotion on RAM-only nodes"

printf '\nResults: %d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
if [[ "$FAIL_COUNT" -ne 0 ]]; then
  exit 1
fi
