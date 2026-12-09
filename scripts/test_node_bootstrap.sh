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

NODE_BOOTSTRAP_LIB_ONLY=1
# shellcheck source=elektrine-node-bootstrap.sh
source "$BOOTSTRAP_SH"

PASS_COUNT=0
FAIL_COUNT=0
MOCK_SERVER_PID=""
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/elektrine-node-bootstrap-test.XXXXXX")"
cleanup() {
  if [[ -n "${MOCK_SERVER_PID:-}" ]]; then
    kill "$MOCK_SERVER_PID" >/dev/null 2>&1 || true
    wait "$MOCK_SERVER_PID" >/dev/null 2>&1 || true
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
  if printf '%s\n' "$haystack" | grep -Fq -- "$needle"; then
    pass "$label"
  else
    fail "${label} (missing '${needle}')"
  fi
}

assert_not_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if printf '%s\n' "$haystack" | grep -Fq -- "$needle"; then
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

assert_eq "edge_proxy,kt_witness,maid_exit,mta_relay,ohttp_relay" \
  "$(validate_roles "ohttp_relay,mta_relay,kt_witness,maid_exit,edge_proxy")" \
  "validate_roles accepts all 5 allowlisted roles"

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

# 3a. maid_exit alone: UDP 51820 + TCP 443; TCP 22 & TCP 25 blocked inbound & outbound
nft_maid="$(render_nftables_rules "maid_exit")"
assert_contains "$nft_maid" "type filter hook input priority 0; policy drop;" "maid_exit input defaults to drop"
assert_contains "$nft_maid" "tcp dport 22 counter drop" "maid_exit blocks TCP 22"
assert_contains "$nft_maid" "tcp dport 25 counter drop" "maid_exit blocks TCP 25"
assert_contains "$nft_maid" 'iifname "eth0" tcp dport { 443 } accept' "maid_exit alone opens TCP 443"
assert_contains "$nft_maid" 'iifname "eth0" udp dport { 51820 } accept' "maid_exit opens UDP 51820"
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

# 3c. mta_relay ON: opens TCP 25, 465, 587 inbound & outbound + loopback 127.0.0.1 admin socket; TCP 22 still closed
nft_mta="$(render_nftables_rules "mta_relay")"
assert_contains "$nft_mta" "tcp dport 22 counter drop" "mta_relay still blocks TCP 22"
assert_contains "$nft_mta" 'iifname "eth0" tcp dport { 25, 465, 587 } accept' "mta_relay opens inbound TCP 25, 465, 587"
assert_contains "$nft_mta" "tcp dport { 25, 465, 587 } accept" "mta_relay allows outbound TCP 25, 465, 587"
assert_contains "$nft_mta" 'iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1' "mta_relay allows loopback 127.0.0.1 admin socket"
assert_not_contains "$nft_mta" "tcp dport 25 counter drop" "mta_relay removes outbound/inbound port 25 block"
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
assert_contains "$nft_all" 'iifname "eth0" tcp dport { 25, 80, 443, 465, 587, 8443 } accept' "all roles merge sorted unique TCP ports"
assert_contains "$nft_all" 'iifname "eth0" udp dport { 443, 51820 } accept' "all roles merge sorted unique UDP ports"
assert_contains "$nft_all" "tcp dport 22 counter drop" "all roles still block TCP 22"

# -- 4. Systemd Role Unit Resolution -----------------------------------------

units_mta_no_rspamd="$(resolve_role_units "mta_relay" "false")"
assert_contains "$units_mta_no_rspamd" "elektrine-mta-outbound.service" "mta_relay enables mta-outbound"
assert_contains "$units_mta_no_rspamd" "elektrine-mta-inbound.service" "mta_relay enables mta-inbound"
assert_not_contains "$units_mta_no_rspamd" "elektrine-rspamd.service" "mta_relay with rspamd=false does not start rspamd"
assert_not_contains "$units_mta_no_rspamd" "elektrine-maid-agent.service" "mta_relay does not start maid-node"

units_mta_rspamd="$(resolve_role_units "mta_relay" "true")"
assert_contains "$units_mta_rspamd" "elektrine-rspamd.service" "mta_relay with rspamd=true starts rspamd"

units_maid_rspamd="$(resolve_role_units "maid_exit" "true")"
assert_eq "elektrine-maid-agent.service" "$units_maid_rspamd" \
  "maid_exit with rspamd=true starts only maid-node (never rspamd)"

# -- 5. Signed Attestation Metadata & SEV-SNP REPORT_DATA Binding ------------

att_key="${TMP_ROOT}/attest-ed25519.pem"
rd_file="${TMP_ROOT}/sev-snp-report-data.hex"
clean_mounts_file="${TMP_ROOT}/proc_mounts_clean"
cat > "$clean_mounts_file" <<'EOF'
rootfs / rootfs rw 0 0
tmpfs /.uki tmpfs rw,nosuid,nodev 0 0
/dev/vda1 /boot vfat ro,relatime 0 0
overlay / overlay rw,relatime,lowerdir=/newroot/.uki/ro,upperdir=/newroot/.uki/upper,workdir=/newroot/.uki/work 0 0
EOF

att_json="$(
  NODE_ATTEST_KEY_PEM="$att_key" \
  NODE_BOOT_ID="test-boot-001" \
  NODE_KERNEL_RELEASE="6.12.0-elektrine-node-uki" \
  NODE_BOOTED_AT="2026-12-08T05:00:00Z" \
  NODE_ATTESTED_AT="2026-12-08T05:01:00Z" \
  NODE_SWAP_BYTES="0" \
  NODE_PROC_MOUNTS_FILE="$clean_mounts_file" \
  NODE_ATT_WRITE_REPORT_DATA="$rd_file" \
  build_attestation_metadata "Abc123.Nodes.Elektrine.Com." "edge_proxy,maid_exit" "false"
)"

python3 - "$att_json" "$actual_combo_a" "$rd_file" <<'PY'
import base64, hashlib, json, sys

payload = json.loads(sys.argv[1])
expected_digest = sys.argv[2]
rd_hex = open(sys.argv[3], "r", encoding="utf-8").read().strip()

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

expected_rd = hashlib.sha512(
    b"elektrine-dedicated-node-sev-snp-v1\x00"
    + payload["public_key"].encode()
    + b"\x00abc123.nodes.elektrine.com\x00test-boot-001\x00"
    + expected_digest.encode()
).hexdigest()
assert rd_hex == expected_rd, (rd_hex, expected_rd)
PY
pass "build_attestation_metadata produces valid dedicated-node-attest-v1 JSON with exact SEV-SNP REPORT_DATA binding"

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
  NODE_PROC_MOUNTS_FILE="$dirty_mounts_file" \
  build_attestation_metadata "dirty.nodes.elektrine.com" "edge_proxy" "false"
)"
python3 - "$dirty_json" <<'PY'
import json, sys
m = json.loads(sys.argv[1])["measurements"]
assert m["ram_only"] is False, m
assert m["readonly_root"] is False, m
assert m["mlockall_active"] is False, m
PY
pass "build_attestation_metadata honestly reports ram_only=false and readonly_root=false on writable root"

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

# Role runtime env generation emits EDGE_OHTTP_GATEWAY_URL, edge signing vars, maid keys, and kt_witness vars
full_roles_digest="$(compute_role_mask_digest "edge_proxy,maid_exit,kt_witness" "false")"
full_env="${TMP_ROOT}/full.env"
cat > "$full_env" <<EOF
NODE_PUBLIC_ID=nod_full123456
NODE_HOSTNAME=full.nodes.elektrine.com
NODE_ROLES=edge_proxy,maid_exit,kt_witness
NODE_RSPAMD_ENABLED=false
NODE_ROLE_MASK_DIGEST=${full_roles_digest}
NODE_API_KEY=secret_node_api_key
NODE_WEBHOOK_SECRET=secret_webhook_value
ELEKTRINE_API_BASE_URL=https://elektrine.com
EDGE_SITE_HMAC_SECRET=edge_hmac_secret_val
EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
MAID_FLEET_REGISTRATION_KEY=maid_fleet_reg_val
KT_WITNESS_LOG_ORIGIN=elektrine.com/kt/v1
KT_WITNESS_LOG_PUBKEY=dGVzdHB1YmtleQ==
KT_WITNESS_LOGS=elektrine.com/kt/v1|dGVzdHB1YmtleQ==
EOF
load_node_env "$full_env"
NODE_ROLE_ENV_DIR="${TMP_ROOT}/role-env" configure_role_runtime_env
edge_generated="$(cat "${TMP_ROOT}/role-env/edge.env")"
maid_generated="$(cat "${TMP_ROOT}/role-env/maid.env")"
kt_generated="$(cat "${TMP_ROOT}/role-env/kt-witness.env")"
assert_contains "$edge_generated" "EDGE_OHTTP_GATEWAY_URL=https://elektrine.com/api/ohttp" \
  "configure_role_runtime_env writes default EDGE_OHTTP_GATEWAY_URL"
assert_contains "$edge_generated" "EDGE_SITE_HMAC_SECRET=edge_hmac_secret_val" \
  "configure_role_runtime_env forwards EDGE_SITE_HMAC_SECRET"
assert_contains "$edge_generated" "EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" \
  "configure_role_runtime_env forwards EDGE_CONTROL_PLANE_ED25519_PUBKEY_HEX"
assert_contains "$maid_generated" "API_KEY=secret_node_api_key" \
  "configure_role_runtime_env writes API_KEY for maid_exit"
assert_contains "$maid_generated" "MAID_FLEET_REGISTRATION_KEY=maid_fleet_reg_val" \
  "configure_role_runtime_env forwards MAID_FLEET_REGISTRATION_KEY"
assert_contains "$kt_generated" "KT_WITNESS_LOG_ORIGIN=elektrine.com/kt/v1" \
  "configure_role_runtime_env forwards KT_WITNESS_LOG_ORIGIN"
assert_contains "$kt_generated" "KT_WITNESS_LOG_PUBKEY=dGVzdHB1YmtleQ==" \
  "configure_role_runtime_env forwards KT_WITNESS_LOG_PUBKEY"
assert_contains "$kt_generated" "KT_WITNESS_LOGS=elektrine.com/kt/v1|dGVzdHB1YmtleQ==" \
  "configure_role_runtime_env forwards KT_WITNESS_LOGS"

# -- 7. Cmdline Bootstrap Delivery (Mock HTTP Control Plane) -----------------

boot_port_file="${TMP_ROOT}/mock_bootstrap_port"
boot_expected_digest="$(compute_role_mask_digest "edge_proxy,maid_exit" "false")"
boot_expected_token="valid_bootstrap_token_abcdef123456"

python3 - "$boot_port_file" "$boot_expected_token" "$boot_expected_digest" <<'PY' &
import http.server
import json
import sys

port_file, expected_token, expected_digest = sys.argv[1:4]
expected_path = "/api/compute/nodes/nod_abcdef123456/bootstrap"
node_env_text = "\n".join([
    "EDGE_OHTTP_GATEWAY_URL=https://elektrine.com/ohttp",
    "ELEKTRINE_API_BASE_URL=https://elektrine.com",
    "NODE_API_KEY=bootstrapped_node_api_key_value",
    "NODE_CONTROL_PLANE_URL=https://elektrine.com",
    "NODE_CUSTOM_DOMAIN=",
    "NODE_HOSTNAME=abc123.nodes.elektrine.com",
    "NODE_PUBLIC_ID=nod_abcdef123456",
    f"NODE_ROLE_MASK_DIGEST={expected_digest}",
    "NODE_ROLES=edge_proxy,maid_exit",
    "NODE_RSPAMD_ENABLED=false",
    "NODE_WEBHOOK_SECRET=bootstrapped_webhook_secret_value",
]) + "\n"


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length > 0:
            self.rfile.read(length)
        auth = self.headers.get("Authorization", "")
        if self.path == expected_path and auth == f"Bearer {expected_token}":
            body = json.dumps({
                "ok": True,
                "public_id": "nod_abcdef123456",
                "hostname": "abc123.nodes.elektrine.com",
                "status": "provisioning",
                "node_env": node_env_text,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = json.dumps({"ok": False, "error": "unauthorized"}).encode("utf-8")
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
with open(port_file, "w", encoding="utf-8") as fh:
    fh.write(str(server.server_address[1]))
server.serve_forever()
PY
MOCK_SERVER_PID=$!

mock_port=""
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if [[ -s "$boot_port_file" ]]; then
    mock_port="$(tr -d '[:space:]' < "$boot_port_file")"
    break
  fi
  sleep 0.1
done

assert_neq "" "$mock_port" "mock bootstrap HTTP server bound local port"

cmdline_good="${TMP_ROOT}/cmdline_good"
printf 'console=ttyS0 ip=198.51.100.10 elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://127.0.0.1:%s elektrine.bootstrap_token=%s\n' \
  "$mock_port" "$boot_expected_token" > "$cmdline_good"

boot_env_out="${TMP_ROOT}/ram/node.env"
NODE_ENV_PATH="$boot_env_out" \
NODE_CMDLINE_PATH="$cmdline_good" \
NODE_BOOTSTRAP_MAX_ATTEMPTS=1 \
  bootstrap_node_env_from_cmdline >/dev/null

assert_eq "0600" \
  "$(python3 -c 'import os,stat,sys; print(f"{stat.S_IMODE(os.stat(sys.argv[1]).st_mode):04o}")' "$boot_env_out")" \
  "bootstrap_node_env_from_cmdline writes node.env atomically with mode 0600"

load_node_env "$boot_env_out"
assert_eq "nod_abcdef123456" "$NODE_PUBLIC_ID" \
  "bootstrapped node.env loads NODE_PUBLIC_ID cleanly"
assert_eq "bootstrapped_node_api_key_value" "$NODE_API_KEY" \
  "bootstrapped node.env loads NODE_API_KEY cleanly"
assert_eq "https://elektrine.com" "$NODE_CONTROL_PLANE_URL" \
  "bootstrapped node.env loads NODE_CONTROL_PLANE_URL cleanly"
assert_eq "$boot_expected_digest" "$NODE_COMPUTED_ROLE_MASK_DIGEST" \
  "bootstrapped node.env passes role_mask_digest verification"

# Wrong bearer token is rejected (401) without writing node.env
cmdline_bad_tok="${TMP_ROOT}/cmdline_bad_tok"
printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://127.0.0.1:%s elektrine.bootstrap_token=wrong_bootstrap_token_999\n' \
  "$mock_port" > "$cmdline_bad_tok"
boot_env_unauth="${TMP_ROOT}/ram/unauth.env"
assert_fails "bootstrap_node_env_from_cmdline rejects 401 unauthorized token" \
  env NODE_ENV_PATH="$boot_env_unauth" NODE_CMDLINE_PATH="$cmdline_bad_tok" NODE_BOOTSTRAP_MAX_ATTEMPTS=1 \
  bash -c 'NODE_BOOTSTRAP_LIB_ONLY=1 source "$1"; bootstrap_node_env_from_cmdline' _ "$BOOTSTRAP_SH"
assert_eq "missing" "$( [[ -e "$boot_env_unauth" ]] && echo exists || echo missing )" \
  "bootstrap_node_env_from_cmdline leaves no file on 401"

# Invalid node_id rejected
cmdline_bad_id="${TMP_ROOT}/cmdline_bad_id"
printf 'elektrine.node_id=../evil elektrine.control_plane=http://127.0.0.1:%s elektrine.bootstrap_token=%s\n' \
  "$mock_port" "$boot_expected_token" > "$cmdline_bad_id"
assert_fails "bootstrap_node_env_from_cmdline rejects invalid node_id" \
  bootstrap_node_env_from_cmdline "${TMP_ROOT}/ram/bad_id.env" "$cmdline_bad_id"

# Untrusted non-HTTPS control_plane rejected
cmdline_http_remote="${TMP_ROOT}/cmdline_http_remote"
printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://evil.example elektrine.bootstrap_token=%s\n' \
  "$boot_expected_token" > "$cmdline_http_remote"
assert_fails "bootstrap_node_env_from_cmdline rejects non-HTTPS non-loopback control_plane" \
  bootstrap_node_env_from_cmdline "${TMP_ROOT}/ram/bad_cp.env" "$cmdline_http_remote"

# Missing bootstrap_token rejected
cmdline_no_tok="${TMP_ROOT}/cmdline_no_tok"
printf 'elektrine.node_id=nod_abcdef123456 elektrine.control_plane=http://127.0.0.1:%s\n' \
  "$mock_port" > "$cmdline_no_tok"
assert_fails "bootstrap_node_env_from_cmdline rejects missing bootstrap_token" \
  bootstrap_node_env_from_cmdline "${TMP_ROOT}/ram/no_tok.env" "$cmdline_no_tok"

# Symlink destination rejected
boot_symlink="${TMP_ROOT}/ram/link.env"
ln -s "$boot_env_out" "$boot_symlink"
assert_fails "bootstrap_node_env_from_cmdline rejects symlink destination" \
  bootstrap_node_env_from_cmdline "$boot_symlink" "$cmdline_good"

# -- 8. Control Plane API Endpoint Assertions --------------------------------

bootstrap_src="$(cat "$BOOTSTRAP_SH")"
assert_contains "$bootstrap_src" '/api/compute/nodes/${node_id}/bootstrap' \
  "bootstrap_node_env_from_cmdline targets /api/compute/nodes/:public_id/bootstrap"
assert_contains "$bootstrap_src" '/api/compute/${NODE_PUBLIC_ID}/attest' \
  "post_node_attestation targets /api/compute/:public_id/attest"
assert_contains "$bootstrap_src" '/api/compute/${NODE_PUBLIC_ID}/heartbeat' \
  "post_node_heartbeat targets /api/compute/:public_id/heartbeat"
assert_not_contains "$bootstrap_src" "/api/node""s/" \
  "bootstrap script has no stale legacy node API paths"

printf '\nResults: %d passed, %d failed\n' "$PASS_COUNT" "$FAIL_COUNT"
if [[ "$FAIL_COUNT" -ne 0 ]]; then
  exit 1
fi
